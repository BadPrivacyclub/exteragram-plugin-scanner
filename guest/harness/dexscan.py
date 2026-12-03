"""DEX analysis on top of androguard.

- API use per method, grouped into categories (network, Telegram data, dynamic code, native, ...);
- behaviours in the spirit of Quark-engine: category combinations inside a method and the methods it
  calls (two levels deep), so that "reads MessagesStorage and opens a connection" is one finding;
- hidden strings: static decryptor methods are executed by a small Dalvik interpreter on the constant
  arguments found at their call sites, the way dex-oracle and Simplify do it;
- Java-like source of the classes involved, from androguard's DAD decompiler.

Plain dexparse is used for files too large for a full analysis within the time budget.
"""

import re
import signal
import time

import obfuscation

try:
    from loguru import logger

    logger.remove()
    from androguard.core.analysis.analysis import Analysis
    from androguard.core.dex import DEX
    from androguard.decompiler.decompile import DvClass

    AVAILABLE = True
except Exception as _import_error:
    AVAILABLE = False
    IMPORT_ERROR = repr(_import_error)

MAX_FULL = 8 * 1024 * 1024
DECRYPT_BUDGET = 6.0
DECOMPILE_CLASS_SECONDS = 4
MAX_DECOMPILED = 10
MAX_SOURCE = 24 * 1024
URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>]{4,200}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")

API_GROUPS = {
    "network": ("Ljava/net/URL;->openConnection", "Ljava/net/URL;->openStream", "Ljava/net/HttpURLConnection;",
                "Ljavax/net/ssl/HttpsURLConnection;", "Ljava/net/Socket;-><init>", "Ljava/net/Socket;->connect",
                "Lokhttp3/OkHttpClient;", "Lokhttp3/Call;->execute", "Lokhttp3/Call;->enqueue",
                "Ljava/net/DatagramSocket;", "Landroid/net/http/", "Ljava/net/http/"),
    "telegram_data": ("Lorg/telegram/messenger/MessagesStorage;", "Lorg/telegram/messenger/UserConfig;",
                      "Lorg/telegram/tgnet/ConnectionsManager;", "Lorg/telegram/messenger/MessagesController;",
                      "Lorg/telegram/SQLite/", "Lorg/telegram/messenger/ContactsController;",
                      "Lorg/telegram/messenger/SharedConfig;", "Lorg/telegram/messenger/AccountInstance;"),
    "telegram_send": ("Lorg/telegram/messenger/SendMessagesHelper;",),
    "database": ("Landroid/database/sqlite/SQLiteDatabase;->rawQuery", "Landroid/database/sqlite/SQLiteDatabase;->query",
                 "Landroid/database/sqlite/SQLiteDatabase;->openDatabase"),
    "file_read": ("Ljava/io/FileInputStream;-><init>", "Ljava/nio/file/Files;->readAllBytes", "Ljava/io/RandomAccessFile;-><init>",
                  "Ljava/io/FileReader;-><init>"),
    "file_write": ("Ljava/io/FileOutputStream;-><init>", "Ljava/nio/file/Files;->write", "Ljava/io/FileWriter;-><init>"),
    "dynamic_code": ("Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;", "Ldalvik/system/PathClassLoader;",
                     "Ldalvik/system/DexFile;", "Ldalvik/system/BaseDexClassLoader;", "Ljava/lang/ClassLoader;->loadClass",
                     "Ljava/net/URLClassLoader;"),
    "native": ("Ljava/lang/System;->loadLibrary", "Ljava/lang/System;->load(", "Ljava/lang/Runtime;->load", "Ljava/lang/Runtime;->loadLibrary"),
    "reflection": ("Ljava/lang/Class;->forName", "Ljava/lang/reflect/Method;->invoke", "Ljava/lang/Class;->getDeclaredMethod",
                   "Ljava/lang/Class;->getMethod", "Ljava/lang/Class;->getDeclaredField", "Ljava/lang/reflect/Field;->get",
                   "Ljava/lang/reflect/AccessibleObject;->setAccessible"),
    "exec": ("Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;"),
    "crypto": ("Ljavax/crypto/Cipher;", "Ljavax/crypto/spec/SecretKeySpec;", "Ljava/security/MessageDigest;"),
    "encoding": ("Landroid/util/Base64;->decode", "Ljava/util/Base64$Decoder;->decode", "Ljava/util/zip/Inflater;",
                 "Ljava/util/zip/GZIPInputStream;"),
    "device_id": ("Landroid/provider/Settings$Secure;->getString", "Landroid/telephony/TelephonyManager;->getDeviceId",
                  "Landroid/telephony/TelephonyManager;->getSubscriberId", "Landroid/telephony/TelephonyManager;->getLine1Number",
                  "Landroid/telephony/TelephonyManager;->getImei", "Landroid/os/Build;->getSerial"),
    "accounts": ("Landroid/accounts/AccountManager;",),
    "sms": ("Landroid/telephony/SmsManager;", "Landroid/provider/Telephony"),
    "contacts": ("Landroid/provider/ContactsContract",),
    "clipboard": ("Landroid/content/ClipboardManager;->getPrimaryClip",),
    "location": ("Landroid/location/LocationManager;",),
    "installed_apps": ("Landroid/content/pm/PackageManager;->getInstalledPackages",
                       "Landroid/content/pm/PackageManager;->getInstalledApplications"),
    "hooking": ("Lde/robv/android/xposed/", "Lcom/swift/sandhook/", "Ltop/canyie/pine/", "Lme/weishu/epic/",
                "Lcom/bytedance/shadowhook/", "Lcom/exteragram/messenger/plugins/hooks/"),
    "anti_analysis": ("Landroid/os/Debug;->isDebuggerConnected", "Landroid/os/Debug;->waitingForDebugger"),
    "overlay": ("Landroid/view/WindowManager;->addView",),
    "accessibility": ("Landroid/accessibilityservice/",),
    "camera_audio": ("Landroid/hardware/Camera;", "Landroid/hardware/camera2/", "Landroid/media/AudioRecord;",
                     "Landroid/media/MediaRecorder;"),
}

# (id, required categories, any-of categories)
BEHAVIOURS = (
    ("exfil_telegram_data", {"telegram_data", "network"}, ()),
    ("reads_telegram_database", {"telegram_data"}, ("database",)),
    ("exfil_files", {"file_read", "network"}, ()),
    ("exfil_device_id", {"device_id", "network"}, ()),
    ("exfil_contacts", {"contacts", "network"}, ()),
    ("exfil_clipboard", {"clipboard", "network"}, ()),
    ("exfil_accounts", {"accounts", "network"}, ()),
    ("exfil_installed_apps", {"installed_apps", "network"}, ()),
    ("download_and_load_code", {"network", "dynamic_code"}, ()),
    ("download_and_load_native", {"network", "native"}, ("file_write",)),
    ("decode_and_load_code", {"dynamic_code"}, ("encoding", "crypto")),
    ("drops_code_to_disk", {"file_write", "dynamic_code"}, ()),
    ("sends_messages", {"telegram_send"}, ()),
    ("shell_exec", {"exec"}, ()),
    ("reads_sms", {"sms"}, ()),
    ("hooks_methods", {"hooking"}, ()),
    ("anti_debug", {"anti_analysis"}, ()),
    ("screen_overlay", {"overlay"}, ()),
    ("records_camera_audio", {"camera_audio"}, ()),
    ("reflective_telegram_access", {"reflection", "telegram_data"}, ()),
)

PRINTABLE = re.compile(r"^[\x20-\x7e -￿\t\r\n]+$")


class Unsupported(Exception):
    pass


class Timeout(Exception):
    pass


def i32(v):
    return ((int(v) + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def i64(v):
    return ((int(v) + 0x8000000000000000) & 0xFFFFFFFFFFFFFFFF) - 0x8000000000000000


def norm(signature):
    return signature.replace(" ", "")


class JArray(list):
    def __init__(self, elem, values):
        super().__init__(values)
        self.elem = elem


class Builder:
    def __init__(self, text=""):
        self.parts = [text]

    def text(self):
        return "".join(self.parts)


def jstr(value):
    if isinstance(value, str):
        return value
    if isinstance(value, Builder):
        return value.text()
    if isinstance(value, JArray) and value.elem == "C":
        return "".join(chr(c & 0xFFFF) for c in value)
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    raise Unsupported("string of " + type(value).__name__)


def to_bytes(value, charset="UTF-8"):
    data = jstr(value).encode("utf-8" if "utf" in charset.lower() else "latin-1", "replace")
    return JArray("B", [b - 256 if b > 127 else b for b in data])


def from_bytes(arr, offset=0, length=None):
    data = bytes(b & 0xFF for b in arr[offset:None if length is None else offset + length])
    return data.decode("utf-8", "replace")


def java_hash(s):
    h = 0
    for ch in s:
        h = i32(31 * h + ord(ch))
    return h


def b64decode(text):
    import base64
    text = jstr(text) if not isinstance(text, JArray) else from_bytes(text)
    text = text.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    data = base64.b64decode(text)
    return JArray("B", [b - 256 if b > 127 else b for b in data])


NATIVES = {
    "Ljava/lang/Object;-><init>()V": lambda a: None,
    "Ljava/lang/String;->toCharArray()[C": lambda a: JArray("C", [ord(c) for c in jstr(a[0])]),
    "Ljava/lang/String;->length()I": lambda a: len(jstr(a[0])),
    "Ljava/lang/String;->isEmpty()Z": lambda a: int(not jstr(a[0])),
    "Ljava/lang/String;->charAt(I)C": lambda a: ord(jstr(a[0])[a[1]]),
    "Ljava/lang/String;->getBytes()[B": lambda a: to_bytes(a[0]),
    "Ljava/lang/String;->getBytes(Ljava/lang/String;)[B": lambda a: to_bytes(a[0], jstr(a[1])),
    "Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B": lambda a: to_bytes(a[0], str(a[1])),
    "Ljava/lang/String;->substring(I)Ljava/lang/String;": lambda a: jstr(a[0])[a[1]:],
    "Ljava/lang/String;->substring(II)Ljava/lang/String;": lambda a: jstr(a[0])[a[1]:a[2]],
    "Ljava/lang/String;->intern()Ljava/lang/String;": lambda a: jstr(a[0]),
    "Ljava/lang/String;->toString()Ljava/lang/String;": lambda a: jstr(a[0]),
    "Ljava/lang/String;->trim()Ljava/lang/String;": lambda a: jstr(a[0]).strip(),
    "Ljava/lang/String;->toLowerCase()Ljava/lang/String;": lambda a: jstr(a[0]).lower(),
    "Ljava/lang/String;->toUpperCase()Ljava/lang/String;": lambda a: jstr(a[0]).upper(),
    "Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;": lambda a: jstr(a[0]) + jstr(a[1]),
    "Ljava/lang/String;->hashCode()I": lambda a: java_hash(jstr(a[0])),
    "Ljava/lang/String;->equals(Ljava/lang/Object;)Z": lambda a: int(jstr(a[0]) == jstr(a[1])),
    "Ljava/lang/String;->indexOf(I)I": lambda a: jstr(a[0]).find(chr(a[1])),
    "Ljava/lang/String;->indexOf(Ljava/lang/String;)I": lambda a: jstr(a[0]).find(jstr(a[1])),
    "Ljava/lang/String;->replace(CC)Ljava/lang/String;": lambda a: jstr(a[0]).replace(chr(a[1]), chr(a[2])),
    "Ljava/lang/String;->replace(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;":
        lambda a: jstr(a[0]).replace(jstr(a[1]), jstr(a[2])),
    "Ljava/lang/String;->valueOf(C)Ljava/lang/String;": lambda a: chr(a[0] & 0xFFFF),
    "Ljava/lang/String;->valueOf(I)Ljava/lang/String;": lambda a: str(a[0]),
    "Ljava/lang/String;->valueOf([C)Ljava/lang/String;": lambda a: jstr(a[0]),
    "Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;": lambda a: jstr(a[0]),
    "Ljava/lang/String;->copyValueOf([C)Ljava/lang/String;": lambda a: jstr(a[0]),
    "Landroid/util/Base64;->decode(Ljava/lang/String;I)[B": lambda a: b64decode(a[0]),
    "Landroid/util/Base64;->decode([BI)[B": lambda a: b64decode(a[0]),
    "Ljava/util/Base64;->getDecoder()Ljava/util/Base64$Decoder;": lambda a: "decoder",
    "Ljava/util/Base64;->getUrlDecoder()Ljava/util/Base64$Decoder;": lambda a: "decoder",
    "Ljava/util/Base64;->getMimeDecoder()Ljava/util/Base64$Decoder;": lambda a: "decoder",
    "Ljava/util/Base64$Decoder;->decode(Ljava/lang/String;)[B": lambda a: b64decode(a[1]),
    "Ljava/util/Base64$Decoder;->decode([B)[B": lambda a: b64decode(a[1]),
    "Ljava/nio/charset/Charset;->forName(Ljava/lang/String;)Ljava/nio/charset/Charset;": lambda a: jstr(a[0]),
    "Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I": lambda a: i32(int(jstr(a[0]))),
    "Ljava/lang/Integer;->parseInt(Ljava/lang/String;I)I": lambda a: i32(int(jstr(a[0]), a[1])),
    "Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;": lambda a: a[0],
    "Ljava/lang/Integer;->intValue()I": lambda a: a[0],
    "Ljava/lang/Character;->valueOf(C)Ljava/lang/Character;": lambda a: a[0],
    "Ljava/lang/Character;->charValue()C": lambda a: a[0],
    "Ljava/lang/Math;->abs(I)I": lambda a: i32(abs(a[0])),
    "Ljava/lang/Math;->min(II)I": lambda a: min(a[0], a[1]),
    "Ljava/lang/Math;->max(II)I": lambda a: max(a[0], a[1]),
}


def _sb_append(a):
    a[0].parts.append(jstr(a[1]) if not isinstance(a[1], int) else str(a[1]))
    return a[0]


def _sb_append_char(a):
    a[0].parts.append(chr(a[1] & 0xFFFF))
    return a[0]


def _sb_reverse(a):
    a[0].parts = [a[0].text()[::-1]]
    return a[0]


def _sb_set_char(a):
    text = list(a[0].text())
    text[a[1]] = chr(a[2] & 0xFFFF)
    a[0].parts = ["".join(text)]


def _arraycopy(a):
    src, sp, dst, dp, n = a
    dst[dp:dp + n] = src[sp:sp + n]


NATIVES.update({
    "Ljava/lang/StringBuilder;-><init>()V": lambda a: None,
    "Ljava/lang/StringBuilder;-><init>(I)V": lambda a: None,
    "Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V": lambda a: a[0].parts.append(jstr(a[1])),
    "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;": _sb_append,
    "Ljava/lang/StringBuilder;->append(Ljava/lang/Object;)Ljava/lang/StringBuilder;": _sb_append,
    "Ljava/lang/StringBuilder;->append(Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;": _sb_append,
    "Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;": _sb_append,
    "Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;": _sb_append,
    "Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;": _sb_append_char,
    "Ljava/lang/StringBuilder;->append([C)Ljava/lang/StringBuilder;": _sb_append,
    "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;": lambda a: a[0].text(),
    "Ljava/lang/StringBuilder;->reverse()Ljava/lang/StringBuilder;": _sb_reverse,
    "Ljava/lang/StringBuilder;->length()I": lambda a: len(a[0].text()),
    "Ljava/lang/StringBuilder;->charAt(I)C": lambda a: ord(a[0].text()[a[1]]),
    "Ljava/lang/StringBuilder;->setCharAt(IC)V": _sb_set_char,
    "Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V": _arraycopy,
    "Ljava/util/Arrays;->copyOf([BI)[B": lambda a: JArray("B", (list(a[0]) + [0] * a[1])[:a[1]]),
    "Ljava/util/Arrays;->copyOfRange([BII)[B": lambda a: JArray("B", a[0][a[1]:a[2]]),
    "Ljava/util/Arrays;->copyOf([CI)[C": lambda a: JArray("C", (list(a[0]) + [0] * a[1])[:a[1]]),
})
for _name in ("Ljava/lang/String;-><init>([C)V", "Ljava/lang/String;-><init>([B)V", "Ljava/lang/String;-><init>(Ljava/lang/String;)V",
              "Ljava/lang/String;-><init>([BLjava/lang/String;)V", "Ljava/lang/String;-><init>([BLjava/nio/charset/Charset;)V",
              "Ljava/lang/String;-><init>([CII)V", "Ljava/lang/String;-><init>([BII)V"):
    NATIVES[_name] = "string_ctor"
STATIC_CONSTANTS = {
    "Ljava/nio/charset/StandardCharsets;->UTF_8": "UTF-8", "Ljava/nio/charset/StandardCharsets;->US_ASCII": "US-ASCII",
    "Ljava/nio/charset/StandardCharsets;->ISO_8859_1": "ISO-8859-1",
}


def params_of(descriptor):
    """Parameter type list of a method descriptor like (Ljava/lang/String;I[B)Ljava/lang/String;."""
    inner = norm(descriptor)[1:norm(descriptor).index(")")]
    out, i = [], 0
    while i < len(inner):
        start = i
        while inner[i] == "[":
            i += 1
        if inner[i] == "L":
            i = inner.index(";", i)
        out.append(inner[start:i + 1])
        i += 1
    return out


def return_of(descriptor):
    return norm(descriptor).split(")", 1)[1]


class Interpreter:
    """Executes static methods of one DEX on constant arguments, with String/StringBuilder/arrays only."""

    def __init__(self, dex, deadline):
        self.methods = {}
        for cls in dex.get_classes():
            for m in cls.get_methods():
                self.methods[f"{m.get_class_name()}->{m.get_name()}{norm(m.get_descriptor())}"] = m
        self.classes = {sig.split("->")[0] for sig in self.methods}
        self.statics = {}
        self.initialised = set()
        self.deadline = deadline
        self.programs = {}

    def program(self, method):
        key = id(method)
        if key not in self.programs:
            code, addr, by_addr = [], 0, {}
            for ins in method.get_instructions():
                by_addr[addr] = len(code)
                code.append((addr, ins.get_name(), ins.get_operands(), ins))
                addr += ins.get_length()
            self.programs[key] = (code, by_addr)
        return self.programs[key]

    def clinit(self, cls):
        if cls in self.initialised:
            return
        self.initialised.add(cls)
        method = self.methods.get(f"{cls}-><clinit>()V")
        if method is not None:
            self.run(method, [], depth=1)

    def call(self, signature, args, depth):
        signature = norm(signature)
        native = NATIVES.get(signature)
        if native == "string_ctor":
            return "ctor", None
        if native is not None:
            return "value", native(args)
        method = self.methods.get(signature)
        if method is None or method.get_code() is None:
            raise Unsupported(signature)
        return "value", self.run(method, args, depth + 1)

    def run(self, method, args, depth=0, step_limit=300000):
        if depth > 8:
            raise Unsupported("depth")
        code_item = method.get_code()
        regs = [None] * code_item.get_registers_size()
        base = len(regs) - code_item.get_ins_size()
        types = params_of(method.get_descriptor())
        if "static" not in method.get_access_flags_string():
            raise Unsupported("instance method")
        pos = base
        for t, value in zip(types, args):
            regs[pos] = value
            pos += 2 if t in ("J", "D") else 1
        code, by_addr = self.program(method)
        pc, result, steps = 0, None, 0
        while True:
            steps += 1
            if steps > step_limit:
                raise Unsupported("step limit")
            if steps % 4096 == 0 and time.monotonic() > self.deadline:
                raise Timeout()
            addr, name, ops, ins = code[pc]
            jump = None
            r = [o[1] for o in ops if o[0] == 0]
            lit = next((o[1] for o in ops if o[0] == 1), None)
            off = next((o[1] for o in ops if o[0] == 3), None)
            ref = next((o[2] for o in ops if o[0] >= 256), None)
            if name == "nop":
                pass
            elif name.startswith("move-result"):
                regs[r[0]] = result
            elif name.startswith("move-exception"):
                raise Unsupported(name)
            elif name.startswith("move"):
                regs[r[0]] = regs[r[1]]
            elif name == "return-void":
                return None
            elif name.startswith("return"):
                return regs[r[0]]
            elif name.startswith("const-string"):
                regs[r[0]] = ref
            elif name == "const-class":
                regs[r[0]] = ("class", ref)
            elif name.startswith("const"):
                regs[r[0]] = lit
            elif name == "check-cast":
                pass
            elif name == "array-length":
                regs[r[0]] = len(regs[r[1]])
            elif name == "new-instance":
                if ref == "Ljava/lang/StringBuilder;":
                    regs[r[0]] = Builder()
                elif ref == "Ljava/lang/String;":
                    regs[r[0]] = ("new-string", r[0])
                else:
                    raise Unsupported("new " + str(ref))
            elif name == "new-array":
                size = regs[r[1]]
                if not isinstance(size, int) or size < 0 or size > 4 * 1024 * 1024:
                    raise Unsupported("array size")
                elem = ref[1:]
                regs[r[0]] = JArray(elem, [None if elem.startswith(("L", "[")) else 0] * size)
            elif name.startswith("filled-new-array"):
                result = JArray(ref[1:], [regs[i] for i in r])
            elif name == "fill-array-data":
                payload = code[by_addr[addr + off * 2]][3]
                width, data = payload.element_width, payload.data
                arr = regs[r[0]]
                signed = arr.elem not in ("C",)
                values = [int.from_bytes(data[i:i + width], "little", signed=signed) for i in range(0, width * payload.size, width)]
                arr[:len(values)] = values
            elif name == "throw":
                raise Unsupported("throw")
            elif name.startswith("goto"):
                jump = addr + off * 2
            elif name in ("packed-switch", "sparse-switch"):
                payload = code[by_addr[addr + off * 2]][3]
                value = regs[r[0]]
                keys = payload.keys if name == "sparse-switch" else [payload.first_key + i for i in range(len(payload.targets))]
                if value in keys:
                    jump = addr + payload.targets[keys.index(value)] * 2
            elif name.startswith("cmp"):
                a, b = regs[r[1]], regs[r[2]]
                regs[r[0]] = (a > b) - (a < b)
            elif name.startswith("if-"):
                a = regs[r[0]]
                if len(r) > 1:
                    b = regs[r[1]]
                else:
                    b = 0
                    if a is None or isinstance(a, (str, JArray, Builder, tuple)):
                        a = 0 if a is None else 1
                cond = name[3:].replace("z", "")
                ok = {"eq": a == b, "ne": a != b, "lt": a < b, "ge": a >= b, "gt": a > b, "le": a <= b}[cond]
                if ok:
                    jump = addr + off * 2
            elif name.startswith("aget"):
                arr, idx = regs[r[1]], regs[r[2]]
                if not isinstance(arr, list) or not 0 <= idx < len(arr):
                    raise Unsupported("aget")
                regs[r[0]] = arr[idx]
            elif name.startswith("aput"):
                arr, idx, value = regs[r[1]], regs[r[2]], regs[r[0]]
                if not isinstance(arr, list) or not 0 <= idx < len(arr):
                    raise Unsupported("aput")
                if name == "aput-byte":
                    value = ((value + 128) & 0xFF) - 128
                elif name == "aput-char":
                    value &= 0xFFFF
                elif name == "aput-short":
                    value = ((value + 0x8000) & 0xFFFF) - 0x8000
                arr[idx] = value
            elif name.startswith("sget"):
                field = ref.split(" ")[0]
                owner = field.split("->")[0]
                if field in STATIC_CONSTANTS:
                    regs[r[0]] = STATIC_CONSTANTS[field]
                elif owner not in self.classes:
                    raise Unsupported("external static " + field)
                else:
                    self.clinit(owner)
                    regs[r[0]] = self.statics.get(field, 0 if ref.split(" ")[-1] in "IJBCSZFD" else None)
            elif name.startswith("sput"):
                self.statics[ref.split(" ")[0]] = regs[r[0]]
            elif name.startswith(("iget", "iput", "instance-of", "monitor")):
                raise Unsupported(name)
            elif name.startswith("invoke"):
                sig = norm(ref)
                types = params_of(sig.split("->", 1)[1][sig.split("->", 1)[1].index("("):])
                is_static = name.startswith("invoke-static")
                regs_in = list(r)
                args, i = [], 0
                if not is_static:
                    args.append(regs[regs_in[0]])
                    i = 1
                for t in types:
                    args.append(regs[regs_in[i]])
                    i += 2 if t in ("J", "D") else 1
                kind, value = self.call(sig, args, depth)
                if kind == "ctor":
                    target_reg = regs_in[0]
                    params = types
                    if params == ["Ljava/lang/String;"]:
                        regs[target_reg] = jstr(args[1])
                    elif params[0] == "[C":
                        arr = args[1]
                        start, count = (args[2], args[3]) if len(params) == 3 else (0, len(arr))
                        regs[target_reg] = "".join(chr(c & 0xFFFF) for c in arr[start:start + count])
                    else:
                        arr = args[1]
                        if len(params) == 3 and params[1] == "I":
                            regs[target_reg] = from_bytes(arr, args[2], args[3])
                        else:
                            regs[target_reg] = from_bytes(arr)
                    result = None
                else:
                    result = value
            elif name.startswith(("neg-", "not-")) or "-to-" in name:
                v = regs[r[1]]
                op = name
                if op == "neg-int":
                    v = i32(-v)
                elif op == "not-int":
                    v = i32(~v)
                elif op == "neg-long":
                    v = i64(-v)
                elif op == "not-long":
                    v = i64(~v)
                elif op.startswith("neg-"):
                    v = -v
                elif op == "int-to-byte":
                    v = ((v + 128) & 0xFF) - 128
                elif op == "int-to-char":
                    v &= 0xFFFF
                elif op == "int-to-short":
                    v = ((v + 0x8000) & 0xFFFF) - 0x8000
                elif op in ("long-to-int", "float-to-int", "double-to-int"):
                    v = i32(int(v))
                elif op in ("float-to-long", "double-to-long"):
                    v = i64(int(v))
                elif op.endswith(("-to-float", "-to-double")):
                    v = float(v)
                regs[r[0]] = v
            elif re.match(r"^r?(add|sub|mul|div|rem|and|or|xor|shl|shr|ushr|rsub)-(int|long|float|double)", name):
                kind = name.split("/")[0]
                op, typ = kind.split("-")[0], kind.split("-")[1]
                if "/2addr" in name:
                    a, b = regs[r[0]], regs[r[1]]
                elif "/lit" in name or name == "rsub-int":
                    a, b = regs[r[1]], lit
                else:
                    a, b = regs[r[1]], regs[r[2]]
                regs[r[0]] = arith(op, typ, a, b)
            else:
                raise Unsupported(name)
            if jump is not None:
                if jump not in by_addr:
                    raise Unsupported("bad jump")
                pc = by_addr[jump]
            else:
                pc += 1
                if pc >= len(code):
                    raise Unsupported("fell off")


def arith(op, typ, a, b):
    if op == "rsub":
        op, a, b = "sub", b, a
    if typ in ("float", "double"):
        return {"add": a + b, "sub": a - b, "mul": a * b, "div": a / b if b else float("inf"),
                "rem": a % b if b else float("nan")}[op]
    wrap = i32 if typ == "int" else i64
    bits = 32 if typ == "int" else 64
    if op in ("div", "rem"):
        if b == 0:
            raise Unsupported("division by zero")
        q = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)
        return wrap(q if op == "div" else a - q * b)
    if op in ("shl", "shr", "ushr"):
        s = b & (bits - 1)
        if op == "shl":
            return wrap(a << s)
        if op == "shr":
            return wrap(a >> s)
        return wrap((a & ((1 << bits) - 1)) >> s)
    return wrap({"add": a + b, "sub": a - b, "mul": a * b, "and": a & b, "or": a | b, "xor": a ^ b}[op])


def plausible(text, source):
    return (isinstance(text, str) and 3 <= len(text) <= 4000 and text != source and PRINTABLE.match(text)
            and sum(c.isalnum() or c in "/.:_-?=&%@ " for c in text) >= 0.75 * len(text))


DECRYPTOR_PARAMS = {"Ljava/lang/String;", "I", "[B", "[C", "J", "[I"}


def decrypt_strings(dex, analysis, deadline):
    """Finds static String-returning methods called with constant arguments and runs them."""
    interp = Interpreter(dex, deadline)
    candidates = {}
    for sig, m in interp.methods.items():
        desc = norm(m.get_descriptor())
        if (m.get_code() is not None and "static" in m.get_access_flags_string() and return_of(desc) == "Ljava/lang/String;"
                and params_of(desc) and set(params_of(desc)) <= DECRYPTOR_PARAMS and m.get_code().get_insns_size() < 4000):
            candidates[sig] = m
    results, failed = [], set()
    per_method = {}
    for cls in dex.get_classes():
        for m in cls.get_methods():
            if m.get_code() is None:
                continue
            known = {}
            last = None
            for ins in m.get_instructions():
                name, ops = ins.get_name(), ins.get_operands()
                regs = [o[1] for o in ops if o[0] == 0]
                if name.startswith("const-string"):
                    known[regs[0]] = next(o[2] for o in ops if o[0] >= 256)
                    continue
                if name.startswith("const") and not name.startswith("const-class"):
                    known[regs[0]] = next((o[1] for o in ops if o[0] == 1), 0)
                    continue
                if name.startswith("move-result") and last is not None:
                    known[regs[0]] = last
                    last = None
                    continue
                last = None
                if name.startswith("invoke-static"):
                    sig = norm(next(o[2] for o in ops if o[0] >= 256))
                    if sig in candidates and sig not in failed and all(r in known for r in regs):
                        if time.monotonic() > deadline or len(results) >= 400:
                            return results, per_method
                        args = [known[r] for r in regs]
                        types = params_of(sig[sig.index("("):])
                        if any((t == "Ljava/lang/String;") != isinstance(a, str) for t, a in zip(types, args)):
                            continue
                        try:
                            value = interp.run(candidates[sig], args)
                        except Timeout:
                            return results, per_method
                        except Exception:
                            failed.add(sig)
                            continue
                        source = args[0] if args and isinstance(args[0], str) else None
                        if plausible(value, source):
                            caller = f"{m.get_class_name()}->{m.get_name()}"
                            results.append({"method": caller, "decryptor": sig.split("(")[0], "value": value[:500],
                                            "input": (str(args[0])[:80] if args else ""),
                                            "raw_input": args[0] if len(args) == 1 and isinstance(args[0], (str, int)) else None})
                            per_method.setdefault(caller, []).append(value)
                            last = value
                        continue
                for r in regs[:1]:
                    if not name.startswith(("invoke", "if-", "aput", "sput", "iput", "return", "throw", "fill-array", "packed", "sparse")):
                        known.pop(r, None)
    return results, per_method


def categories_of(callees):
    out = {}
    for callee in callees:
        for cat, prefixes in API_GROUPS.items():
            if callee.startswith(prefixes):
                out.setdefault(cat, set()).add(callee)
    return out


def string_categories(strings, own_cats):
    """Class names in strings (Class.forName targets, decrypted names) count as API use when reflection is present."""
    out = {}
    if "reflection" not in own_cats and "dynamic_code" not in own_cats:
        return out
    for s in strings:
        if not isinstance(s, str) or "." not in s or len(s) > 200:
            continue
        cls = "L" + s.replace(".", "/") + ";"
        for cat, prefixes in API_GROUPS.items():
            if any(p.startswith(cls) or cls.startswith(p) for p in prefixes):
                out.setdefault(cat, set()).add(f"{cls} (reflection)")
    return out


def with_alarm(seconds, fn):
    def on_alarm(_sig, _frame):
        raise Timeout()

    if not hasattr(signal, "SIGALRM"):
        return fn()
    try:
        previous = signal.signal(signal.SIGALRM, on_alarm)
    except ValueError:
        return fn()
    signal.alarm(seconds)
    try:
        return fn()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def java_literal(value):
    if isinstance(value, int):
        return str(value)
    out = []
    for c in str(value):
        if c in "\"\\":
            out.append("\\" + c)
        elif 0x20 <= ord(c) < 0x7F:
            out.append(c)
        else:
            out.append("\\u%04x" % ord(c))
    return '"' + "".join(out) + '"'


def annotate(source, decrypted):
    """Appends the decrypted value as a comment after each decryptor call in decompiled source."""
    import json
    for d in decrypted:
        owner, name = d["decryptor"].split("->")
        call = f"{owner[1:-1].replace('/', '.')}.{name}({java_literal(d['raw_input'])})"
        source = source.replace(call, f"{call} /* {json.dumps(d['value'], ensure_ascii=False)} */")
    return source


def analyse(data, used_classes=(), framework_prefixes=()):
    """Returns (info, events) or None when androguard is unavailable or the file is too large."""
    if not AVAILABLE or len(data) > MAX_FULL:
        return None
    started = time.monotonic()
    dex = DEX(data)
    analysis = Analysis()
    analysis.add(dex)
    analysis.create_xref()
    own_methods, method_info = {}, {}
    for ma in analysis.get_methods():
        if ma.is_external():
            continue
        m = ma.get_method()
        cls = m.get_class_name()
        if cls.startswith(framework_prefixes):
            continue
        key = f"{cls}->{m.get_name()}"
        callees = [f"{x[1].class_name}->{x[1].name}{norm(str(x[1].descriptor))}" for x in ma.get_xref_to()]
        internal = [f"{x[1].class_name}->{x[1].name}" for x in ma.get_xref_to() if not x[1].is_external()]
        strings = []
        if m.get_code() is not None:
            for ins in m.get_instructions():
                if ins.get_name().startswith("const-string"):
                    strings.extend(o[2] for o in ins.get_operands() if o[0] >= 256)
        own_methods[key] = ma
        method_info[key] = {"callees": callees, "internal": internal, "strings": strings}
    decrypted, per_method = decrypt_strings(dex, analysis, time.monotonic() + DECRYPT_BUDGET)
    for key, values in per_method.items():
        if key in method_info:
            method_info[key]["strings"].extend(values)
    own_cats = {}
    for key, info in method_info.items():
        cats = categories_of(info["callees"])
        for cat, ev in string_categories(info["strings"], cats).items():
            cats.setdefault(cat, set()).update(ev)
        own_cats[key] = cats

    def closure(key, depth=2):
        cats = {k: set(v) for k, v in own_cats.get(key, {}).items()}
        frontier, seen = [key], {key}
        for _ in range(depth):
            nxt = []
            for k in frontier:
                for callee in method_info.get(k, {}).get("internal", []):
                    if callee not in seen and callee in own_cats:
                        seen.add(callee)
                        nxt.append(callee)
                        for cat, ev in own_cats[callee].items():
                            cats.setdefault(cat, set()).update(ev)
            frontier = nxt
        return cats

    behaviours = {}
    for key in method_info:
        cats = closure(key)
        for bid, required, any_of in BEHAVIOURS:
            if required <= set(cats) and (not any_of or set(any_of) & set(cats)):
                entry = behaviours.setdefault(bid, {"id": bid, "methods": [], "evidence": set()})
                if len(entry["methods"]) < 6:
                    entry["methods"].append(key)
                for cat in required | (set(any_of) & set(cats)):
                    entry["evidence"].update(list(cats[cat])[:4])
    behaviour_list = [{"id": b["id"], "methods": b["methods"], "evidence": sorted(b["evidence"])[:12]} for b in behaviours.values()]
    try:
        obfuscation_list = obfuscation.dex(dex, method_info, decrypted, per_method, framework_prefixes)
    except Exception as e:
        obfuscation_list = [{"technique": "analysis_error", "family": None, "value": 0, "detail": f"{type(e).__name__}: {e}"[:200]}]
    api_counts = {}
    for cats in own_cats.values():
        for cat in cats:
            api_counts[cat] = api_counts.get(cat, 0) + 1
    all_strings = [s for info in method_info.values() for s in info["strings"]]
    urls = sorted({m.group(0) for s in all_strings for m in URL_RE.finditer(s)})[:80]
    ips = sorted({m.group(0) for s in all_strings for m in IP_RE.finditer(s)})[:30]
    own_classes = sorted({k.split("->")[0] for k in method_info})
    used = []
    for name in used_classes:
        cls = "L" + name.replace(".", "/") + ";"
        if cls in own_classes:
            methods = [k for k in method_info if k.startswith(cls + "->")]
            cats = {}
            for k in methods:
                for cat, ev in closure(k).items():
                    cats.setdefault(cat, set()).update(ev)
            used.append({"class": name, "categories": sorted(cats), "evidence": sorted({e for v in cats.values() for e in v})[:12]})
    focus = []
    for b in behaviour_list:
        for k in b["methods"]:
            cls = k.split("->")[0]
            if cls not in focus:
                focus.append(cls)
    for u in used:
        cls = "L" + u["class"].replace(".", "/") + ";"
        if cls not in focus:
            focus.insert(0, cls)
    decompiled = []
    for cls_name in focus[:MAX_DECOMPILED]:
        cls = next((c for c in dex.get_classes() if c.get_name() == cls_name), None)
        if cls is None:
            continue
        try:
            def work():
                dv = DvClass(cls, analysis)
                dv.process()
                return dv.get_source()
            source = with_alarm(DECOMPILE_CLASS_SECONDS, work)
            source = annotate(source, [d for d in decrypted if d["raw_input"] is not None])
            decompiled.append({"class": cls_name[1:-1].replace("/", "."), "source": source[:MAX_SOURCE]})
        except Exception as e:
            decompiled.append({"class": cls_name[1:-1].replace("/", "."), "error": type(e).__name__})
    info = {
        "engine": "androguard", "classes": len(own_classes), "methods": len(method_info),
        "behaviours": behaviour_list, "api_categories": api_counts, "decrypted_strings": [{k: v for k, v in d.items() if k != "raw_input"} for d in decrypted[:200]],
        "used_by_plugin": used, "decompiled": decompiled, "urls": urls, "ips": ips, "obfuscation": obfuscation_list,
        "elapsed": round(time.monotonic() - started, 2),
    }
    events = [{"kind": "dex.behaviour", "target": b["id"], "methods": b["methods"][:3], "evidence": b["evidence"][:6]}
              for b in behaviour_list]
    events += [{"kind": "dex.decrypted", "target": d["value"][:300], "decryptor": d["decryptor"], "method": d["method"]}
               for d in decrypted[:200]]
    events += [{"kind": "dex.used_class", "target": u["class"], "categories": u["categories"], "evidence": u["evidence"][:6]}
               for u in used]
    events += [{"kind": "bin.string", "target": u} for u in urls + ips]
    events += [{"kind": "dex.obfuscation", "target": o["family"] or o["technique"], "technique": o["technique"], "detail": o["detail"]}
               for o in obfuscation_list if o["technique"] != "analysis_error"]
    return info, events
