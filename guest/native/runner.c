/*
 * plugscope-native: loads an Android native library inside the guest VM and records what it does.
 *
 *   plugscope-native <library.so> <dump-dir> [export ...]
 *
 * The library is loaded with the phone's bionic linker, JNI_OnLoad is called with a fake JavaVM and
 * JNIEnv that log every call, and the library's mappings plus new anonymous executable regions are
 * dumped after the constructors and after JNI_OnLoad, so that code decrypted at load time can be
 * compared with the file on disk. Each listed export and each method passed to RegisterNatives is
 * then called once in a forked child with placeholder arguments.
 *
 * Events are JSON lines on stdout.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <ucontext.h>
#include <unistd.h>

static long dispatch(int slot, long a0, long a1, long a2, long a3, long a4, long a5);
#include "jni_names.h"

#define HANDLE_BASE 0x71000000UL
#define MAX_OBJS 65536
#define MAX_EVENTS 20000
#define PER_FUNCTION_LOG 64
#define MAX_DUMP_TOTAL (96L * 1024 * 1024)
#define MAX_NATIVES 64

enum { K_CLASS = 1, K_STRING, K_OBJECT, K_ARRAY, K_METHOD, K_FIELD };

typedef struct {
    int kind;
    char *name;
    char *sig;
    char *data;
    long len;
    int elem;
} Obj;

typedef struct {
    char name[128];
    char sig[256];
    void *fn;
} Native;

static Obj objs[MAX_OBJS];
static int nobjs = 1;
static long events = 0;
static int calls[JNI_SLOTS];
static void *slots[JNI_SLOTS];
static struct JNINativeInterface *env_table = (struct JNINativeInterface *)slots;
static JNIEnv env_ptr;
static struct JNIInvokeInterface vm_table;
static JavaVM vm_ptr;
static const char *lib_path;
static char lib_real[PATH_MAX];
static const char *dump_dir;
static uintptr_t lib_base;
static long dumped_total = 0;
static Native natives[MAX_NATIVES];
static int nnatives = 0;
static const char *stage = "load";

static void jstr(const char *s, long max) {
    putchar('"');
    for (long i = 0; s && s[i] && i < max; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c < 0x20) {
            printf("\\u%04x", c);
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

static int budget(void) { return events++ < MAX_EVENTS; }

static void flush_line(void) {
    putchar('\n');
    fflush(stdout);
}

static void *handle_of(int index) { return (void *)(HANDLE_BASE + (uintptr_t)index * 16); }

static Obj *obj_of(const void *h) {
    uintptr_t v = (uintptr_t)h;
    if (v < HANDLE_BASE || (v - HANDLE_BASE) % 16) return NULL;
    v = (v - HANDLE_BASE) / 16;
    return v > 0 && v < (uintptr_t)nobjs ? &objs[v] : NULL;
}

static void *make(int kind, const char *name, const char *sig) {
    if (nobjs >= MAX_OBJS) return handle_of(MAX_OBJS - 1);
    Obj *o = &objs[nobjs];
    o->kind = kind;
    o->name = name ? strdup(name) : NULL;
    o->sig = sig ? strdup(sig) : NULL;
    return handle_of(nobjs++);
}

static const char *name_of(const void *h) {
    Obj *o = obj_of(h);
    return o && o->name ? o->name : "";
}

static long offset_of(const void *p) {
    Dl_info info;
    if (p && dladdr(p, &info) && info.dli_fname && strcmp(info.dli_fname, lib_path) == 0)
        return (long)((uintptr_t)p - (uintptr_t)info.dli_fbase);
    return lib_base && (uintptr_t)p >= lib_base ? (long)((uintptr_t)p - lib_base) : -1;
}

/* Answers for calls whose results a library typically checks: package, paths, device identity. */
static void *answer(const char *member) {
    static const char *table[][2] = {
        {"getPackageName", "com.exteragram.messenger"},
        {"getPackageCodePath", "/data/app/~~kZ2vQ8x1b3nY0aR5mT7sLw==/com.exteragram.messenger-9cF3nQ1x0dVb2rT4yU6iPw==/base.apk"},
        {"sourceDir", "/data/app/~~kZ2vQ8x1b3nY0aR5mT7sLw==/com.exteragram.messenger-9cF3nQ1x0dVb2rT4yU6iPw==/base.apk"},
        {"getAbsolutePath", "/data/user/0/com.exteragram.messenger/files"},
        {"getPath", "/data/user/0/com.exteragram.messenger/files"},
        {"getCanonicalPath", "/data/user/0/com.exteragram.messenger/files"},
        {"dataDir", "/data/user/0/com.exteragram.messenger"},
        {"nativeLibraryDir", "/data/app/~~kZ2vQ8x1b3nY0aR5mT7sLw==/com.exteragram.messenger-9cF3nQ1x0dVb2rT4yU6iPw==/lib/arm64"},
        {"MODEL", "SM-S918B"}, {"BRAND", "samsung"}, {"MANUFACTURER", "samsung"}, {"DEVICE", "dm3q"},
        {"PRODUCT", "dm3qxxx"}, {"HARDWARE", "qcom"}, {"BOARD", "kalama"}, {"RELEASE", "14"},
        {"FINGERPRINT", "samsung/dm3qxxx/dm3q:14/UP1A.231005.007/S918BXXU3BWK8:user/release-keys"},
        {"TAGS", "release-keys"}, {"TYPE", "user"}, {"HOST", "21DJB0E1"}, {"versionName", "12.1.1"},
        {"toString", "java.lang.Object@4f2a1c7"},
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
        if (member && strcmp(member, table[i][0]) == 0) return make(K_STRING, table[i][1], NULL);
    return NULL;
}

static void log_call(int slot, const char *a, const char *b, const char *c) {
    if (calls[slot]++ >= PER_FUNCTION_LOG || !budget()) return;
    printf("{\"ev\":\"jni\",\"stage\":\"%s\",\"fn\":\"%s\"", stage, JNI_NAMES[slot]);
    if (a && *a) { printf(",\"a\":"); jstr(a, 400); }
    if (b && *b) { printf(",\"b\":"); jstr(b, 400); }
    if (c && *c) { printf(",\"c\":"); jstr(c, 2000); }
    putchar('}');
    flush_line();
}

static int elem_size(const char *fn) {
    if (strstr(fn, "Boolean") || strstr(fn, "Byte")) return 1;
    if (strstr(fn, "Char") || strstr(fn, "Short")) return 2;
    if (strstr(fn, "Long") || strstr(fn, "Double")) return 8;
    if (strstr(fn, "Object")) return sizeof(void *);
    return 4;
}

static int starts(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

static int ends(const char *s, const char *p) {
    size_t n = strlen(s), m = strlen(p);
    return n >= m && strcmp(s + n - m, p) == 0;
}

static void save_blob(const char *kind, const void *data, long len) {
    static int counter = 0;
    if (!data || len <= 0 || dumped_total + len > MAX_DUMP_TOTAL) return;
    char path[PATH_MAX];
    /* The pid keeps files of forked native calls apart; they inherit the same counter. */
    snprintf(path, sizeof(path), "%s/%s_%d_%d.bin", dump_dir, kind, (int)getpid(), counter++);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    if (write(fd, data, len) == len) dumped_total += len;
    close(fd);
    printf("{\"ev\":\"blob\",\"stage\":\"%s\",\"kind\":\"%s\",\"size\":%ld,\"file\":", stage, kind, len);
    jstr(path, PATH_MAX);
    putchar('}');
    flush_line();
}

static char *utf16_to_utf8(const jchar *s, long n) {
    char *out = malloc(n * 3 + 1), *p = out;
    for (long i = 0; i < n; i++) {
        unsigned c = s[i];
        if (c < 0x80) *p++ = (char)c;
        else if (c < 0x800) { *p++ = 0xC0 | (c >> 6); *p++ = 0x80 | (c & 0x3F); }
        else { *p++ = 0xE0 | (c >> 12); *p++ = 0x80 | ((c >> 6) & 0x3F); *p++ = 0x80 | (c & 0x3F); }
    }
    *p = 0;
    return out;
}

static long dispatch(int slot, long a0, long a1, long a2, long a3, long a4, long a5) {
    const char *fn = JNI_NAMES[slot];
    (void)a0;
    if (strcmp(fn, "GetVersion") == 0) return JNI_VERSION_1_6;
    if (strcmp(fn, "FindClass") == 0) {
        log_call(slot, (const char *)a1, NULL, NULL);
        return (long)make(K_CLASS, (const char *)a1, NULL);
    }
    if (strcmp(fn, "DefineClass") == 0) {
        log_call(slot, (const char *)a1, NULL, NULL);
        save_blob("defineclass", (const void *)a3, (long)a4);
        return (long)make(K_CLASS, (const char *)a1, NULL);
    }
    if (strcmp(fn, "GetMethodID") == 0 || strcmp(fn, "GetStaticMethodID") == 0) {
        log_call(slot, name_of((void *)a1), (const char *)a2, (const char *)a3);
        return (long)make(K_METHOD, (const char *)a2, (const char *)a3);
    }
    if (strcmp(fn, "GetFieldID") == 0 || strcmp(fn, "GetStaticFieldID") == 0) {
        log_call(slot, name_of((void *)a1), (const char *)a2, (const char *)a3);
        return (long)make(K_FIELD, (const char *)a2, (const char *)a3);
    }
    if (strcmp(fn, "NewStringUTF") == 0) {
        log_call(slot, NULL, NULL, (const char *)a1);
        return (long)make(K_STRING, a1 ? (const char *)a1 : "", NULL);
    }
    if (strcmp(fn, "NewString") == 0) {
        char *s = utf16_to_utf8((const jchar *)a1, a2);
        log_call(slot, NULL, NULL, s);
        void *h = make(K_STRING, s, NULL);
        free(s);
        return (long)h;
    }
    if (strcmp(fn, "GetStringUTFChars") == 0 || strcmp(fn, "GetStringCritical") == 0) {
        Obj *o = obj_of((void *)a1);
        if (a2) *(jboolean *)a2 = JNI_FALSE;
        if (strcmp(fn, "GetStringCritical") == 0) {
            const char *s = o && o->name ? o->name : "";
            long n = strlen(s);
            jchar *w = calloc(n + 1, sizeof(jchar));
            for (long i = 0; i < n; i++) w[i] = (unsigned char)s[i];
            return (long)w;
        }
        return (long)(o && o->name ? o->name : "");
    }
    if (strcmp(fn, "GetStringChars") == 0) {
        const char *s = name_of((void *)a1);
        long n = strlen(s);
        jchar *w = calloc(n + 1, sizeof(jchar));
        for (long i = 0; i < n; i++) w[i] = (unsigned char)s[i];
        if (a2) *(jboolean *)a2 = JNI_TRUE;
        return (long)w;
    }
    if (strcmp(fn, "GetStringUTFLength") == 0 || strcmp(fn, "GetStringLength") == 0) return (long)strlen(name_of((void *)a1));
    if (strcmp(fn, "GetStringUTFRegion") == 0) {
        const char *s = name_of((void *)a1);
        long n = strlen(s);
        long start = a2 < n ? a2 : n, len = a3 < n - start ? a3 : n - start;
        memcpy((char *)a4, s + start, len);
        ((char *)a4)[len] = 0;
        return 0;
    }
    if (strcmp(fn, "GetStringRegion") == 0) {
        const char *s = name_of((void *)a1);
        long n = strlen(s);
        for (long i = 0; i < a3 && a2 + i < n; i++) ((jchar *)a4)[i] = (unsigned char)s[a2 + i];
        return 0;
    }
    if (starts(fn, "Release")) return 0;
    if (strcmp(fn, "GetArrayLength") == 0) {
        Obj *o = obj_of((void *)a1);
        return o ? o->len : 0;
    }
    if (starts(fn, "New") && ends(fn, "Array")) {
        long n = a1 < 0 ? 0 : (a1 > (1L << 26) ? (1L << 26) : a1);
        void *h = make(K_ARRAY, fn + 3, NULL);
        Obj *o = obj_of(h);
        o->elem = elem_size(fn);
        o->len = n;
        o->data = calloc(n ? n : 1, o->elem);
        return (long)h;
    }
    if (strcmp(fn, "GetObjectArrayElement") == 0) {
        Obj *o = obj_of((void *)a1);
        return o && o->data && a2 >= 0 && a2 < o->len ? ((long *)o->data)[a2] : 0;
    }
    if (strcmp(fn, "SetObjectArrayElement") == 0) {
        Obj *o = obj_of((void *)a1);
        if (o && o->data && a2 >= 0 && a2 < o->len) ((long *)o->data)[a2] = a3;
        return 0;
    }
    if ((starts(fn, "Get") && ends(fn, "ArrayElements")) || strcmp(fn, "GetPrimitiveArrayCritical") == 0) {
        Obj *o = obj_of((void *)a1);
        if (a2) *(jboolean *)a2 = JNI_FALSE;
        return (long)(o && o->data ? o->data : calloc(1, 16));
    }
    if (starts(fn, "Get") && ends(fn, "ArrayRegion")) {
        Obj *o = obj_of((void *)a1);
        if (o && o->data && a2 >= 0 && a3 >= 0 && a2 + a3 <= o->len) memcpy((void *)a4, o->data + a2 * o->elem, a3 * o->elem);
        return 0;
    }
    if (starts(fn, "Set") && ends(fn, "ArrayRegion")) {
        Obj *o = obj_of((void *)a1);
        if (o && o->data && a2 >= 0 && a3 >= 0 && a2 + a3 <= o->len) {
            memcpy(o->data + a2 * o->elem, (void *)a4, a3 * o->elem);
            if (o->elem == 1 && a3 >= 4 && memcmp(o->data, "dex\n", 4) == 0) save_blob("dex_array", o->data, o->len);
        }
        return 0;
    }
    if (strcmp(fn, "RegisterNatives") == 0) {
        const JNINativeMethod *m = (const JNINativeMethod *)a2;
        for (long i = 0; i < a3 && m; i++) {
            if (budget()) {
                printf("{\"ev\":\"register_native\",\"stage\":\"%s\",\"class\":", stage);
                jstr(name_of((void *)a1), 300);
                printf(",\"name\":");
                jstr(m[i].name, 200);
                printf(",\"sig\":");
                jstr(m[i].signature, 400);
                printf(",\"offset\":%ld}", offset_of(m[i].fnPtr));
                flush_line();
            }
            if (nnatives < MAX_NATIVES) {
                snprintf(natives[nnatives].name, sizeof(natives[0].name), "%s", m[i].name);
                snprintf(natives[nnatives].sig, sizeof(natives[0].sig), "%s", m[i].signature);
                natives[nnatives++].fn = m[i].fnPtr;
            }
        }
        return 0;
    }
    if (strcmp(fn, "GetJavaVM") == 0) {
        *(JavaVM **)a1 = &vm_ptr;
        return 0;
    }
    if (strcmp(fn, "NewDirectByteBuffer") == 0) {
        void *h = make(K_OBJECT, "java/nio/DirectByteBuffer", NULL);
        Obj *o = obj_of(h);
        o->data = (char *)a1;
        o->len = a2;
        if (a1 && a2 >= 4 && (memcmp((void *)a1, "dex\n", 4) == 0 || memcmp((void *)a1, "\x7f" "ELF", 4) == 0))
            save_blob("direct_buffer", (void *)a1, a2);
        log_call(slot, NULL, NULL, NULL);
        return (long)h;
    }
    if (strcmp(fn, "GetDirectBufferAddress") == 0) {
        Obj *o = obj_of((void *)a1);
        return (long)(o ? o->data : NULL);
    }
    if (strcmp(fn, "GetDirectBufferCapacity") == 0) {
        Obj *o = obj_of((void *)a1);
        return o ? o->len : -1;
    }
    if (strcmp(fn, "ExceptionOccurred") == 0 || strcmp(fn, "ExceptionCheck") == 0) return 0;
    if (strcmp(fn, "ExceptionClear") == 0 || strcmp(fn, "ExceptionDescribe") == 0) return 0;
    if (strcmp(fn, "Throw") == 0 || strcmp(fn, "ThrowNew") == 0) {
        log_call(slot, name_of((void *)a1), NULL, strcmp(fn, "ThrowNew") == 0 ? (const char *)a2 : NULL);
        return 0;
    }
    if (strcmp(fn, "FatalError") == 0) {
        log_call(slot, NULL, NULL, (const char *)a1);
        _exit(71);
    }
    if (strstr(fn, "Ref") && (starts(fn, "New") || starts(fn, "Delete"))) return starts(fn, "New") ? a1 : 0;
    if (strcmp(fn, "PopLocalFrame") == 0) return a1;
    if (strcmp(fn, "IsSameObject") == 0) return a1 == a2;
    if (strcmp(fn, "GetObjectRefType") == 0) return 1;
    if (strcmp(fn, "GetObjectClass") == 0) {
        Obj *o = obj_of((void *)a1);
        log_call(slot, o && o->name ? o->name : "", NULL, NULL);
        return (long)make(K_CLASS, o && o->kind == K_STRING ? "java/lang/String" : "java/lang/Object", NULL);
    }
    if (strcmp(fn, "GetSuperclass") == 0) return strcmp(name_of((void *)a1), "java/lang/Object") ? (long)make(K_CLASS, "java/lang/Object", NULL) : 0;
    if (starts(fn, "NewObject") || strcmp(fn, "AllocObject") == 0) {
        log_call(slot, name_of((void *)a1), starts(fn, "NewObject") ? name_of((void *)a2) : NULL, NULL);
        return (long)make(K_OBJECT, name_of((void *)a1), NULL);
    }
    if (starts(fn, "Call")) {
        int is_static = strstr(fn, "Static") != NULL, nonvirtual = strstr(fn, "Nonvirtual") != NULL;
        const void *mid = (const void *)(nonvirtual ? a3 : a2);
        Obj *m = obj_of(mid);
        const char *member = m && m->name ? m->name : "";
        log_call(slot, is_static || nonvirtual ? name_of((void *)(nonvirtual ? a2 : a1)) : name_of((void *)a1), member, m ? m->sig : NULL);
        if (strstr(fn, "Object")) {
            void *a = answer(member);
            return (long)(a ? a : make(K_OBJECT, member, NULL));
        }
        return 0;
    }
    if ((starts(fn, "Get") || starts(fn, "GetStatic")) && strstr(fn, "Field")) {
        Obj *f = obj_of((void *)a2);
        const char *member = f && f->name ? f->name : "";
        log_call(slot, name_of((void *)a1), member, NULL);
        if (strcmp(member, "SDK_INT") == 0) return 34;
        if (strstr(fn, "Object")) {
            void *a = answer(member);
            return (long)(a ? a : make(K_OBJECT, member, NULL));
        }
        return 0;
    }
    if (starts(fn, "Set") && strstr(fn, "Field")) {
        Obj *f = obj_of((void *)a2);
        log_call(slot, name_of((void *)a1), f && f->name ? f->name : "", NULL);
        return 0;
    }
    if (starts(fn, "FromReflected")) return (long)make(K_METHOD, "reflected", NULL);
    if (starts(fn, "ToReflected")) return (long)make(K_OBJECT, "java/lang/reflect/Method", NULL);
    log_call(slot, NULL, NULL, NULL);
    return 0;
}

static jint vm_get_env(JavaVM *vm, void **env, jint version) {
    (void)vm;
    (void)version;
    *env = &env_ptr;
    return JNI_OK;
}

static jint vm_attach(JavaVM *vm, JNIEnv **env, void *args) {
    (void)vm;
    (void)args;
    *env = &env_ptr;
    return JNI_OK;
}

static jint vm_ok(JavaVM *vm) {
    (void)vm;
    return JNI_OK;
}

static void setup_jni(void) {
    for (int i = 0; i < JNI_SLOTS; i++) slots[i] = STUBS[i];
    env_ptr = env_table;
    memset(&vm_table, 0, sizeof(vm_table));
    vm_table.DestroyJavaVM = vm_ok;
    vm_table.AttachCurrentThread = vm_attach;
    vm_table.DetachCurrentThread = vm_ok;
    vm_table.GetEnv = vm_get_env;
    vm_table.AttachCurrentThreadAsDaemon = vm_attach;
    vm_ptr = &vm_table;
}

typedef struct {
    uintptr_t start, end;
} Range;

static Range baseline[512];
static int nbaseline = 0;

static int in_baseline(uintptr_t start) {
    for (int i = 0; i < nbaseline; i++)
        if (baseline[i].start == start) return 1;
    return 0;
}

static void dump_region(uintptr_t start, uintptr_t end, const char *perms, unsigned long offset, const char *path) {
    long size = (long)(end - start);
    if (size <= 0 || dumped_total + size > MAX_DUMP_TOTAL || perms[0] != 'r') return;
    char file[PATH_MAX];
    snprintf(file, sizeof(file), "%s/%s_%lx.bin", dump_dir, stage, (unsigned long)start);
    int fd = open(file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    long written = 0;
    for (uintptr_t page = start; page < end; page += 4096) {
        long chunk = (long)(end - page < 4096 ? end - page : 4096);
        if (write(fd, (void *)page, chunk) != chunk) {
            static const char zeros[4096];
            if (lseek(fd, page - start, SEEK_SET) < 0 || write(fd, zeros, chunk) != chunk) break;
        }
        written += chunk;
    }
    close(fd);
    dumped_total += written;
    printf("{\"ev\":\"map\",\"stage\":\"%s\",\"start\":%lu,\"end\":%lu,\"perms\":\"%s\",\"offset\":%lu,\"path\":",
           stage, (unsigned long)start, (unsigned long)end, perms, offset);
    jstr(path, PATH_MAX);
    printf(",\"file\":");
    jstr(file, PATH_MAX);
    putchar('}');
    flush_line();
}

/* mode 0: remember anonymous executable regions; mode 1: dump the library and regions that appeared since. */
static void scan_maps(int mode) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[PATH_MAX + 128];
    while (fgets(line, sizeof(line), f)) {
        unsigned long start, end, offset, inode;
        char perms[8], dev[16], path[PATH_MAX] = "";
        if (sscanf(line, "%lx-%lx %7s %lx %15s %lu %4095[^\n]", &start, &end, perms, &offset, dev, &inode, path) < 6) continue;
        char *p = path;
        while (*p == ' ') p++;
        int anon_exec = perms[2] == 'x' && (*p == 0 || strstr(p, "memfd:") || strstr(p, "[anon"));
        if (mode == 0) {
            if (anon_exec && nbaseline < 512) baseline[nbaseline++] = (Range){start, end};
            continue;
        }
        if (strcmp(p, lib_real) == 0) {
            if (!lib_base && offset == 0) lib_base = start;
            dump_region(start, end, perms, offset, p);
        } else if (anon_exec && !in_baseline(start)) {
            dump_region(start, end, perms, offset, p);
        }
    }
    fclose(f);
}

static void on_crash(int sig, siginfo_t *info, void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    uintptr_t pc = (uintptr_t)uc->uc_mcontext.pc;
    printf("{\"ev\":\"crash\",\"stage\":\"%s\",\"signal\":%d,\"addr\":%lu,\"pc_offset\":%ld}",
           stage, sig, (unsigned long)(uintptr_t)info->si_addr, lib_base && pc >= lib_base ? (long)(pc - lib_base) : -1);
    flush_line();
    _exit(70);
}

static void install_crash_handler(void) {
    static char stack[64 * 1024];
    stack_t ss = {.ss_sp = stack, .ss_size = sizeof(stack), .ss_flags = 0};
    sigaltstack(&ss, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_crash;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP, SIGSYS};
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) sigaction(sigs[i], &sa, NULL);
}

/* Loads the other libraries next to the target first, by absolute path, so DT_NEEDED entries resolve
 * to them by soname whatever the linker's search path is. Libraries that depend on each other may
 * need several rounds. */
static void preload_siblings(void) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", lib_real);
    char *slash = strrchr(dir, '/');
    if (!slash) return;
    *slash = 0;
    int pending = 1;
    for (int round = 0; round < 4 && pending; round++) {
        pending = 0;
        DIR *d = opendir(dir);
        if (!d) return;
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            size_t n = strlen(e->d_name);
            if (n < 4 || strcmp(e->d_name + n - 3, ".so") != 0) continue;
            char path[PATH_MAX];
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
            if (strcmp(path, lib_real) == 0) continue;
            void *h = dlopen(path, RTLD_NOW | RTLD_GLOBAL | RTLD_NOLOAD);
            if (h) continue;
            h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
            if (!h) {
                pending = 1;
                continue;
            }
            printf("{\"ev\":\"preload\",\"name\":");
            jstr(e->d_name, 300);
            putchar('}');
            flush_line();
        }
        closedir(d);
    }
}

typedef jint (*OnLoad)(JavaVM *, void *);
typedef long (*NativeFn)(JNIEnv *, void *, long, long, long, long, long, long);

static void call_in_child(const char *label, void *fn) {
    pid_t pid = fork();
    if (pid == 0) {
        alarm(4);
        stage = "call";
        /* String arguments get the library's own path: container-style libraries decrypt an overlay
         * appended to their own file when asked for it (openCore(path) and similar). */
        long result = ((NativeFn)fn)(&env_ptr, make(K_CLASS, "org/telegram/messenger/ApplicationLoader", NULL),
                                     (long)make(K_STRING, lib_real, NULL), 0, 0, 0, 0, 0);
        Obj *ret = obj_of((void *)result);
        printf("{\"ev\":\"call\",\"name\":");
        jstr(label, 300);
        printf(",\"result\":%ld", result);
        if (ret && ret->kind == K_ARRAY) {
            printf(",\"array\":%ld,\"head\":\"", ret->len);
            for (long i = 0; i < 16 && i < ret->len * ret->elem; i++) printf("%02x", (unsigned char)ret->data[i]);
            putchar('"');
        }
        if (ret && ret->kind == K_STRING) { printf(",\"string\":"); jstr(ret->name, 2000); }
        putchar('}');
        flush_line();
        /* Every byte array a native returns is kept: decrypted overlays are not always in a known format. */
        if (ret && ret->kind == K_ARRAY && ret->elem == 1 && ret->len >= 1024)
            save_blob("native_return", ret->data, ret->len);
        _exit(0);
    }
    int status = 0;
    if (pid > 0) waitpid(pid, &status, 0);
    printf("{\"ev\":\"call_done\",\"name\":");
    jstr(label, 300);
    printf(",\"status\":%d,\"signal\":%d}", WIFEXITED(status) ? WEXITSTATUS(status) : -1, WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    flush_line();
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <library.so> <dump-dir> [export ...]\n", argv[0]);
        return 2;
    }
    lib_path = argv[1];
    dump_dir = argv[2];
    if (!realpath(lib_path, lib_real)) snprintf(lib_real, sizeof(lib_real), "%s", lib_path);
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    setup_jni();
    install_crash_handler();
    stage = "preload";
    preload_siblings();
    scan_maps(0);

    stage = "init";
    void *handle = dlopen(lib_path, RTLD_NOW | RTLD_GLOBAL);
    if (!handle) {
        printf("{\"ev\":\"dlopen\",\"ok\":false,\"error\":");
        jstr(dlerror(), 1000);
        putchar('}');
        flush_line();
        return 3;
    }
    printf("{\"ev\":\"dlopen\",\"ok\":true}");
    flush_line();
    scan_maps(1);

    OnLoad onload = (OnLoad)dlsym(handle, "JNI_OnLoad");
    if (onload) {
        stage = "onload";
        jint version = onload(&vm_ptr, NULL);
        printf("{\"ev\":\"onload\",\"result\":%d}", version);
        flush_line();
        scan_maps(1);
    }

    stage = "calls";
    int called = 0;
    for (int i = 3; i < argc && called < 40; i++, called++) {
        void *fn = dlsym(handle, argv[i]);
        if (fn) call_in_child(argv[i], fn);
    }
    for (int i = 0; i < nnatives && called < 60; i++, called++) call_in_child(natives[i].name, natives[i].fn);
    printf("{\"ev\":\"done\",\"objects\":%d,\"events\":%ld}", nobjs, events);
    flush_line();
    return 0;
}
