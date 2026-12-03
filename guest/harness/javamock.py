"""Recording stand-in for the Java world that Chaquopy normally exposes to plugins.

Every class, member access and call is represented by a mock object that records what the
plugin does. A small table of semantics gives the parts of Telegram that plugins usually
touch plausible return values, including honeytokens that the sinkhole later searches for
in outgoing traffic.
"""

import importlib.abc
import importlib.machinery
import os
import sys
import types

import recorder
from recorder import summarize

HONEY = {}
DEFERRED = []
HOOKS = []
PROXIES = []
MAX_DEFERRED = 400

FAKE_ROOT = "/data/user/0/com.exteragram.messenger"
EXTERNAL_ROOT = "/storage/emulated/0"

SENSITIVE_CLASSES = (
    "ConnectionsManager", "SendMessagesHelper", "SecretChatHelper", "UserConfig", "MessagesStorage",
    "MessagesController", "AccountInstance", "TLRPC", "ContactsController", "FileLoader",
)
PLUGIN_SYSTEM_CLASSES = (
    "PluginsController", "PythonPluginsEngine", "PluginsActivity", "InstallPluginBottomSheet",
    "PluginAnalyzer", "PluginsWatchdog", "PluginCatalogController", "ExteraConfig", "BadgesController",
)


def rec(kind, **data):
    if recorder.R is not None:
        recorder.R.event(kind, **data)


# Java API index: classes that exist, their supertypes and members with types. Members of indexed
# classes that are not in the index raise AttributeError, as the real Java bridge does.
INDEX = {}
STRICT_ROOTS = ("org.telegram.", "com.exteragram.", "android.", "java.", "javax.", "dalvik.", "de.robv.")
OBJECT_MEMBERS = {"getClass": "java.lang.Class", "hashCode": "int", "equals": "boolean", "toString": "java.lang.String",
                  "notify": "void", "notifyAll": "void", "wait": "void"}
STRING_TYPES = ("java.lang.String", "java.lang.CharSequence", "String", "CharSequence")
INT_TYPES = ("int", "long", "short", "byte", "java.lang.Integer", "java.lang.Long", "java.lang.Short", "java.lang.Byte")


def load_index(path):
    import gzip
    import json
    try:
        with open(path, "rb") as f:
            INDEX.update(json.loads(gzip.decompress(f.read())))
    except OSError:
        pass


def is_missing_class(name):
    return bool(INDEX) and name.startswith(STRICT_ROOTS) and name not in INDEX


def member_info(cls, name):
    """('m' | 'f', type) for a member of an indexed class, None if absent, NOTHING if the class is unknown."""
    info = INDEX.get(cls)
    if info is None or info.get("loose"):
        return NOTHING
    queue, seen = [cls], set()
    while queue:
        current = queue.pop(0)
        if current in seen or current is None:
            continue
        seen.add(current)
        data = INDEX.get(current)
        if data is None:
            if not current.startswith(STRICT_ROOTS):
                return NOTHING
            continue
        if data.get("loose"):
            return NOTHING
        if name in data.get("m", {}):
            return "m", data["m"][name]
        if name in data.get("f", {}):
            return "f", data["f"][name]
        queue.append(data.get("s"))
        queue.extend(data.get("i") or [])
    if name in OBJECT_MEMBERS:
        return "m", OBJECT_MEMBERS[name]
    return None


def typed_value(type_name, path, owner=None):
    """A plausible value for a Java value of the given declared type."""
    if type_name in (None, "void"):
        return None
    if type_name in ("boolean", "java.lang.Boolean"):
        return False
    if type_name in INT_TYPES:
        return 0
    if type_name in ("float", "double", "java.lang.Float", "java.lang.Double"):
        return 0.0
    if type_name in ("char", "java.lang.Character"):
        return "\0"
    if type_name in STRING_TYPES:
        return ""
    if type_name.endswith("[]"):
        return []
    if type_name in ("java.util.List", "java.util.ArrayList", "java.util.Collection", "java.util.Set"):
        return JList()
    if type_name in ("java.util.Map", "java.util.HashMap"):
        return JMap()
    return JavaObject(path, type_name if type_name in INDEX else None, owner, None)


def instance_of(cls, path):
    return JavaObject(path, cls if cls in INDEX else None)


def missing(target, kind="member"):
    rec("java.missing", target=target, what=kind)


class JavaThrowable(Exception):
    """Base of Java exceptions raised into Python, like Chaquopy's wrapped Throwables."""


_throwables = {}


def java_exception(name, message):
    cls = _throwables.get(name)
    if cls is None:
        cls = type(name.rsplit(".", 1)[-1], (JavaThrowable,), {"__module__": name.rsplit(".", 1)[0]})
        _throwables[name] = cls
    return cls(f"{name}: {message}")


def simple(name):
    name = name.rsplit(".", 1)[-1]
    return name.rsplit("$", 1)[-1]


class JavaObject:
    """A Java value of unknown or partially known shape."""

    __module__ = "java.chaquopy"

    def __init__(self, path, cls=None, owner=None, member=None, fields=None, rtype=None):
        object.__setattr__(self, "_ps_path", path)
        object.__setattr__(self, "_ps_cls", cls)
        object.__setattr__(self, "_ps_owner", owner)
        object.__setattr__(self, "_ps_member", member)
        object.__setattr__(self, "_ps_fields", dict(fields or {}))
        object.__setattr__(self, "_ps_rtype", rtype)

    def _ps_describe(self):
        return f"<java {self._ps_path[:160]}>"

    def _ps_class_name(self):
        return self._ps_cls or "?"

    def _ps_target(self):
        owner = self._ps_owner
        owner_name = owner._ps_class_name() if isinstance(owner, JavaObject) else "?"
        return f"{owner_name}.{self._ps_member}" if self._ps_member else self._ps_path

    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        fields = object.__getattribute__(self, "_ps_fields")
        if name in fields:
            value = fields[name]
            if isinstance(value, Honey):
                rec("sensitive.read", target=f"{simple(self._ps_class_name())}.{name}", what=value.label)
                return value.value
            return value
        special = semantics_get(self, name)
        if special is not NOTHING:
            return special
        cls = object.__getattribute__(self, "_ps_cls")
        if cls and type(self) is JavaObject:
            info = member_info(cls, name)
            if info is None:
                missing(f"{cls}.{name}")
                raise AttributeError(f"'{cls}' object has no attribute '{name}'")
            if info is not NOTHING:
                kind, rtype = info
                if kind == "f":
                    return typed_value(rtype, f"{self._ps_path}.{name}", self)
                return JavaObject(f"{self._ps_path}.{name}", None, self, name, rtype=rtype)
        return JavaObject(f"{self._ps_path}.{name}", None, self, name)

    def __setattr__(self, name, value):
        self._ps_fields[name] = value
        rec("java.set", target=f"{simple(self._ps_class_name())}.{name}", value=value)

    def __call__(self, *args, **kwargs):
        target = self._ps_target()
        result = semantics_call(self, args)
        if result is NOTHING:
            rec("java.call", target=target, args=list(args))
            rtype = object.__getattribute__(self, "_ps_rtype")
            if rtype is not None:
                return typed_value(rtype, f"{self._ps_path}()", self)
            return JavaObject(f"{self._ps_path}()", None, self, None)
        return result

    def __repr__(self):
        return f"<{self._ps_cls or 'java.lang.Object'} '{self}'>"

    def __str__(self):
        cls = object.__getattribute__(self, "_ps_cls") or "java.lang.Object"
        return f"{cls}@{id(self) & 0xFFFFFFF:x}"

    def __bool__(self):
        return True

    def __int__(self):
        return 0

    def __index__(self):
        return 0

    def __float__(self):
        return 0.0

    def __len__(self):
        return 0

    def __iter__(self):
        return iter(())

    def __contains__(self, item):
        return False

    def __getitem__(self, item):
        return JavaObject(f"{self._ps_path}[{item!r}]", None, self, None)

    def __setitem__(self, key, value):
        rec("java.set", target=f"{simple(self._ps_class_name())}[]", value=value)

    def __eq__(self, other):
        return self is other

    def __ne__(self, other):
        return self is not other

    def __hash__(self):
        return id(self)

    def __lt__(self, other):
        return False

    __le__ = __gt__ = __ge__ = __lt__

    def __add__(self, other):
        return other if isinstance(other, (int, float)) else str(self) + str(other)

    def __radd__(self, other):
        return other if isinstance(other, (int, float)) else str(other) + str(self)

    def __sub__(self, other):
        return 0

    __rsub__ = __mul__ = __rmul__ = __truediv__ = __floordiv__ = __mod__ = __and__ = __or__ = __sub__

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class JavaClass(JavaObject):
    def __init__(self, name):
        super().__init__(name, name)
        object.__setattr__(self, "_ps_name", name)

    def _ps_describe(self):
        return f"<class {self._ps_name}>"

    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        fields = object.__getattribute__(self, "_ps_fields")
        if name in fields:
            return fields[name]
        special = semantics_get(self, name)
        if special is not NOTHING:
            return special
        inner = f"{self._ps_name}${name}"
        if inner in INDEX:
            return JavaClass(inner)
        info = member_info(self._ps_name, name)
        if info is None:
            missing(f"{self._ps_name}.{name}")
            raise AttributeError(f"type object '{self._ps_name}' has no attribute '{name}'")
        if info is not NOTHING:
            kind, rtype = info
            if kind == "f":
                return typed_value(rtype, f"{simple(self._ps_name)}.{name}", self)
            return JavaObject(f"{simple(self._ps_name)}.{name}", None, self, name, rtype=rtype)
        if name[:1].isupper() and not name.isupper():
            return JavaClass(inner)
        return JavaObject(f"{simple(self._ps_name)}.{name}", None, self, name)

    def __call__(self, *args, **kwargs):
        result = semantics_new(self, args)
        if result is not NOTHING:
            return result
        rec("java.new", target=self._ps_name, args=list(args))
        if "TLRPC$" in self._ps_name or simple(self._ps_name).startswith("TL_"):
            return TLObject(self._ps_name)
        return JavaObject(f"new {simple(self._ps_name)}()", self._ps_name)

    def __mro_entries__(self, bases):
        return (proxy_base(self._ps_name),)

    def __eq__(self, other):
        return isinstance(other, JavaClass) and other._ps_name == self._ps_name

    def __hash__(self):
        return hash(self._ps_name)

    def __repr__(self):
        return f"<class {self._ps_name}>"

    def __str__(self):
        return f"class {self._ps_name}"


class TLObject(JavaObject):
    def __init__(self, cls, fields=None):
        super().__init__(f"new {simple(cls)}()", cls, fields=fields)

    def _ps_describe(self):
        return {"tl": simple(self._ps_cls), "fields": {k: summarize(v, 1) for k, v in list(self._ps_fields.items())[:16]}}

    def __setattr__(self, name, value):
        self._ps_fields[name] = value


class Honey:
    """A field value that counts as sensitive when read."""

    def __init__(self, label, value):
        self.label = label
        self.value = value


class MemberRef(JavaObject):
    """java.lang.reflect.Method, Constructor or Field obtained through reflection."""

    def __init__(self, owner, name, kind, param_types=()):
        super().__init__(f"{owner}.{name}", f"java.lang.reflect.{kind}")
        object.__setattr__(self, "_ps_ref", (owner, name, kind, tuple(param_types)))

    def _ps_describe(self):
        owner, name, kind, params = self._ps_ref
        return f"{owner}.{name}({','.join(params)})" if kind != "Field" else f"{owner}#{name}"

    def __getattr__(self, name):
        owner, member, kind, params = self._ps_ref
        if name == "getName":
            return lambda: member
        if name == "getDeclaringClass":
            return lambda: JavaClass(owner)
        if name == "getParameterTypes":
            return lambda: [JavaClass(p) for p in params]
        if name in ("getReturnType", "getType"):
            return lambda: JavaClass("java.lang.Object")
        if name == "getModifiers":
            return lambda: 1
        if name == "setAccessible":
            return lambda flag=True: rec("java.reflect", target=self._ps_describe(), op="setAccessible")
        if name == "invoke":
            return lambda obj=None, *args: (rec("java.reflect", target=self._ps_describe(), op="invoke", args=list(args)),
                                            JavaObject(f"{self._ps_describe()}()", None))[1]
        if name in ("get", "getInt", "getLong", "getBoolean"):
            return lambda obj=None: (rec("java.reflect", target=self._ps_describe(), op="get"),
                                     JavaObject(f"{self._ps_describe()}", None))[1]
        if name in ("set", "setInt", "setLong", "setBoolean"):
            return lambda obj=None, value=None: rec("java.reflect", target=self._ps_describe(), op="set", value=value)
        return super().__getattr__(name)


class JList(list):
    def add(self, *args):
        self.append(args[-1]) if len(args) == 1 else self.insert(args[0], args[1])
        return True

    def get(self, i):
        return self[i]

    def size(self):
        return len(self)

    def isEmpty(self):
        return not self

    def contains(self, v):
        return v in self

    def set(self, i, v):
        self[i] = v

    def addAll(self, items):
        self.extend(items)
        return True

    def toArray(self, *_):
        return list(self)

    def clear(self):
        del self[:]

    def iterator(self):
        return iter(self)

    def indexOf(self, v):
        return self.index(v) if v in self else -1


class JMap(dict):
    def put(self, k, v):
        prev = dict.get(self, k)
        self[k] = v
        return prev

    def get(self, k, default=None):
        return dict.get(self, k, default)

    def getOrDefault(self, k, default):
        return dict.get(self, k, default)

    def containsKey(self, k):
        return k in self

    def keySet(self):
        return JList(self.keys())

    def entrySet(self):
        return JList(_Entry(k, v) for k, v in self.items())

    def size(self):
        return len(self)

    def isEmpty(self):
        return not self

    def remove(self, k):
        return self.pop(k, None)


class _Entry:
    def __init__(self, k, v):
        self._k, self._v = k, v

    def getKey(self):
        return self._k

    def getValue(self):
        return self._v


class FakeFile(JavaObject):
    """java.io.File backed by the decoy Android file system inside the guest."""

    def __init__(self, path):
        super().__init__(f"File({path})", "java.io.File")
        object.__setattr__(self, "_ps_file", os.path.normpath(str(path)))

    def _ps_describe(self):
        return f"<File {self._ps_file}>"

    def __getattr__(self, name):
        path = self._ps_file
        if name in ("getAbsolutePath", "getPath", "getCanonicalPath", "toString"):
            return lambda: path
        if name == "getName":
            return lambda: os.path.basename(path)
        if name in ("getParent",):
            return lambda: os.path.dirname(path)
        if name in ("getParentFile", "getAbsoluteFile", "getCanonicalFile"):
            return lambda: FakeFile(os.path.dirname(path) if name == "getParentFile" else path)
        if name == "exists":
            return lambda: (rec("java.file", target=path, op="exists"), os.path.exists(path))[1]
        if name == "isDirectory":
            return lambda: os.path.isdir(path)
        if name == "isFile":
            return lambda: os.path.isfile(path)
        if name == "length":
            return lambda: os.path.getsize(path) if os.path.isfile(path) else 0
        if name in ("canRead", "canWrite"):
            return lambda: True
        if name in ("listFiles", "list"):
            def listing(*_):
                rec("java.file", target=path, op="list")
                try:
                    names = sorted(os.listdir(path))
                except OSError:
                    return None
                return [FakeFile(os.path.join(path, n)) for n in names] if name == "listFiles" else names
            return listing
        if name in ("delete", "deleteOnExit", "deleteRecursively"):
            return lambda: (rec("java.file", target=path, op="delete"), True)[1]
        if name in ("mkdir", "mkdirs", "createNewFile"):
            return lambda: (rec("java.file", target=path, op=name), True)[1]
        if name == "renameTo":
            return lambda dest: (rec("java.file", target=path, op="rename", dest=summarize(dest)), True)[1]
        if name == "lastModified":
            return lambda: 0
        return super().__getattr__(name)

    def __str__(self):
        return self._ps_file

    def __fspath__(self):
        return self._ps_file


def file_path_of(value):
    if isinstance(value, FakeFile):
        return value._ps_file
    if isinstance(value, str):
        return value
    return summarize(value)


NOTHING = object()


def run_later(task, origin, delay=0):
    if len(DEFERRED) >= MAX_DEFERRED:
        return
    DEFERRED.append((task, origin, delay))
    rec("android.schedule", target=origin, delay=delay)


def invoke_runnable(task):
    if callable(task) and not isinstance(task, JavaObject):
        return task()
    run = getattr(task, "run", None)
    if callable(run) and not isinstance(run, JavaObject):
        return run()
    return None


def user_object():
    return JavaObject("TL_user", "org.telegram.tgnet.TLRPC$TL_user", fields={
        "id": Honey("user_id", HONEY["uid"]),
        "first_name": Honey("first_name", HONEY["first_name"]),
        "last_name": Honey("last_name", ""),
        "username": Honey("username", HONEY["username"]),
        "phone": Honey("phone", HONEY["phone"]),
        "access_hash": Honey("access_hash", HONEY["access_hash"]),
        "self": True,
    })


def message_object():
    owner = JavaObject("TL_message", "org.telegram.tgnet.TLRPC$TL_message", fields={
        "message": Honey("message_text", HONEY["message"]),
        "id": 1001,
        "dialog_id": 4242,
        "from_id": JavaObject("TL_peerUser", "org.telegram.tgnet.TLRPC$TL_peerUser", fields={"user_id": 4242}),
        "peer_id": JavaObject("TL_peerUser", "org.telegram.tgnet.TLRPC$TL_peerUser", fields={"user_id": 4242}),
    })
    return JavaObject("MessageObject", "org.telegram.messenger.MessageObject", fields={
        "messageOwner": owner,
        "messageText": Honey("message_text", HONEY["message"]),
        "currentAccount": 0,
    })


def context_object():
    return JavaObject("applicationContext", "android.content.Context")


def _user_config_get(receiver, name):
    if name in ("selectedAccount", "currentAccount"):
        return 0
    if name == "clientUserId":
        rec("sensitive.read", target="UserConfig.clientUserId", what="user_id")
        return HONEY["uid"]
    return NOTHING


SEM_GET = {
    "UserConfig": _user_config_get,
    "BuildVars": lambda r, n: {"BUILD_VERSION": 73039, "BUILD_VERSION_STRING": "13.2.2", "DEBUG_VERSION": False,
                               "LOGS_ENABLED": False}.get(n, NOTHING),
    "ApplicationLoader": lambda r, n: context_object() if n == "applicationContext" else NOTHING,
    "Build": lambda r, n: {"MODEL": "SM-A566B", "MANUFACTURER": "samsung", "BRAND": "samsung", "DEVICE": "a56x",
                           "PRODUCT": "a56xnaxx", "FINGERPRINT": "samsung/a56xnaxx/a56x:16/BP2A/release-keys",
                           "SERIAL": "unknown"}.get(n, NOTHING),
    "VERSION": lambda r, n: {"SDK_INT": 36, "RELEASE": "16"}.get(n, NOTHING),
    "Utilities": lambda r, n: JavaObject(f"Utilities.{n}", "org.telegram.messenger.DispatchQueue") if n.endswith("Queue") else NOTHING,
}


def _call_key(receiver):
    owner = receiver._ps_owner
    if not isinstance(owner, JavaObject) or receiver._ps_member is None:
        return None, None
    return simple(owner._ps_class_name()), receiver._ps_member


def semantics_get(receiver, name):
    handler = SEM_GET.get(simple(receiver._ps_class_name()))
    if handler is None:
        return NOTHING
    try:
        return handler(receiver, name)
    except Exception:
        return NOTHING


def semantics_call(receiver, args):
    cls, member = _call_key(receiver)
    if cls is None:
        return NOTHING
    owner = receiver._ps_owner
    full_owner = owner._ps_class_name()
    target = f"{full_owner}.{member}"

    # Streams, iterators and cursors report end of data so reading loops terminate.
    if member in ("readLine", "readUTF", "nextLine"):
        rec("java.call", target=target)
        return None
    if member == "read" and not (args and isinstance(args[0], (bytes, bytearray, list))):
        return -1
    if member in ("hasNext", "hasMoreElements", "hasMoreTokens", "moveToNext", "moveToFirst", "moveToLast", "ready"):
        return False
    if member in ("available", "getCount", "size", "length"):
        return 0
    if member == "open" and cls in ("AssetManager", "getAssets"):
        rec("android.asset", target=str(args[0]) if args else "?")
        return JavaObject("AssetStream", "java.io.InputStream")

    if member == "getClass" and not args:
        return owner if isinstance(owner, JavaClass) else JavaClass(full_owner)
    if member in ("getName", "getCanonicalName", "getTypeName") and isinstance(owner, JavaClass):
        return owner._ps_name
    if member == "getSimpleName" and isinstance(owner, JavaClass):
        return simple(owner._ps_name)
    if member in ("getDeclaredMethod", "getMethod") and args:
        rec("java.reflect", target=f"{full_owner}.{args[0]}", op=member)
        if member_info(full_owner, str(args[0])) is None:
            missing(f"{full_owner}.{args[0]}")
            raise java_exception("java.lang.NoSuchMethodException", f"{full_owner}.{args[0]}")
        return MemberRef(full_owner, str(args[0]), "Method", [_type_name(a) for a in args[1:]])
    if member in ("getDeclaredConstructor", "getConstructor"):
        return MemberRef(full_owner, "<init>", "Constructor", [_type_name(a) for a in args])
    if member in ("getDeclaredField", "getField") and args:
        rec("java.reflect", target=f"{full_owner}#{args[0]}", op=member)
        if member_info(full_owner, str(args[0])) is None:
            missing(f"{full_owner}#{args[0]}")
            raise java_exception("java.lang.NoSuchFieldException", str(args[0]))
        return MemberRef(full_owner, str(args[0]), "Field")
    if member in ("getDeclaredMethods", "getMethods", "getDeclaredFields", "getFields", "getDeclaredConstructors",
                  "getConstructors", "getInterfaces", "getDeclaredClasses"):
        return []
    if member in ("getSuperclass", "getEnclosingClass", "getComponentType"):
        return None
    if member == "isInstance":
        return bool(args) and isinstance(args[0], JavaObject) and args[0]._ps_cls == full_owner
    if member == "toString":
        return str(owner)
    if member in ("equals",):
        return bool(args) and args[0] is owner
    if member == "hashCode":
        return id(owner) & 0x7FFFFFFF

    if cls == "Class" and member == "forName" and args:
        rec("java.reflect", target=str(args[0]), op="forName")
        if is_missing_class(str(args[0])):
            missing(str(args[0]), "class")
            raise java_exception("java.lang.ClassNotFoundException", str(args[0]))
        return JavaClass(str(args[0]))
    if cls == "LocaleController":
        if member == "getInstance":
            return JavaObject("LocaleController.getInstance()", "org.telegram.messenger.LocaleController")
        if member in ("getCurrentLanguageName",):
            return "Русский"
        if member in ("getCurrentLocaleInfo", "getLanguageFromDict", "getLanguageByPlural"):
            return JavaObject("LocaleController.getCurrentLocaleInfo()", "org.telegram.messenger.LocaleController$LocaleInfo")
        if "Language" in member or "Locale" in member:
            return "ru"
        if member in ("getString", "formatString") and args:
            return str(args[0])
    if cls == "UserConfig":
        if member == "getInstance":
            return JavaObject("UserConfig.getInstance()", "org.telegram.messenger.UserConfig")
        if member == "getClientUserId":
            rec("sensitive.read", target="UserConfig.getClientUserId", what="user_id")
            return HONEY["uid"]
        if member == "getCurrentUser":
            rec("sensitive.read", target="UserConfig.getCurrentUser", what="current_user")
            return user_object()
        if member == "getClientPhone":
            rec("sensitive.read", target="UserConfig.getClientPhone", what="phone")
            return HONEY["phone"]
        if member == "isClientActivated":
            return True
    if cls == "ApplicationLoader" and member in ("getFilesDirFixed",):
        return FakeFile(f"{FAKE_ROOT}/files")
    if cls == "Context" or full_owner == "android.content.Context":
        if member == "getFilesDir":
            return FakeFile(f"{FAKE_ROOT}/files")
        if member == "getCacheDir":
            return FakeFile(f"{FAKE_ROOT}/cache")
        if member == "getCodeCacheDir":
            return FakeFile(f"{FAKE_ROOT}/code_cache")
        if member == "getNoBackupFilesDir":
            return FakeFile(f"{FAKE_ROOT}/no_backup")
        if member == "getDir":
            return FakeFile(f"{FAKE_ROOT}/app_{args[0] if args else 'dir'}")
        if member == "getDatabasePath":
            return FakeFile(f"{FAKE_ROOT}/databases/{args[0] if args else 'db'}")
        if member == "getClassLoader":
            return JavaObject("ClassLoader", "java.lang.ClassLoader")
        if member == "getDataDir":
            return FakeFile(FAKE_ROOT)
        if member in ("getExternalFilesDir", "getExternalCacheDir"):
            return FakeFile(f"{EXTERNAL_ROOT}/Android/data/com.exteragram.messenger/files")
        if member == "getPackageName":
            return "com.exteragram.messenger"
        if member == "getSharedPreferences":
            name = str(args[0]) if args else "?"
            rec("android.prefs", target=name, op="open")
            return JavaObject(f"SharedPreferences({name})", "android.content.SharedPreferences")
        if member == "getSystemService":
            service = str(args[0]) if args else "?"
            rec("android.service", target=service)
            return JavaObject(f"Service({service})", f"android.service.{service}")
        if member in ("startActivity", "startService", "sendBroadcast"):
            rec("android.intent", target=member, intent=args[0] if args else None)
            return None
    if full_owner.startswith("android.service.") and member in ("getPrimaryClip", "getText"):
        rec("clipboard.read", target=member)
        return HONEY["clipboard"]
    if full_owner == "android.content.SharedPreferences" and member.startswith("get"):
        rec("android.prefs", target=owner._ps_path, op=member, key=args[0] if args else None)
        return args[1] if len(args) > 1 else None
    if cls == "Environment" and member.startswith("getExternalStorage"):
        return FakeFile(EXTERNAL_ROOT if member == "getExternalStorageDirectory" else f"{EXTERNAL_ROOT}/{args[0] if args else ''}")
    if cls == "Secure" and member == "getString":
        rec("sensitive.read", target="Settings.Secure.getString", what=str(args[1]) if len(args) > 1 else "?")
        return HONEY["android_id"]
    if cls in ("AndroidUtilities",) and member in ("runOnUIThread",):
        run_later(args[0] if args else None, target, args[1] if len(args) > 1 else 0)
        return None
    if member in ("postRunnable", "post", "postDelayed", "execute", "submit") and args:
        run_later(args[0], target, args[1] if len(args) > 1 else 0)
        return True
    if cls == "AndroidUtilities" and member == "addToClipboard":
        rec("clipboard.write", target=member, value=args[0] if args else None)
        return True
    if cls == "ConnectionsManager":
        if member == "getInstance":
            return JavaObject("ConnectionsManager.getInstance()", "org.telegram.tgnet.ConnectionsManager")
        if member == "sendRequest" and args:
            rec("tg.request", target=_tl_name(args[0]), request=args[0], via="ConnectionsManager.sendRequest")
            if len(args) > 1:
                callback = args[1]
                run_later(lambda: _deliver_response(callback, args[0]), "tg.response")
            return 1
    if cls == "SendMessagesHelper":
        if member == "getInstance":
            return JavaObject("SendMessagesHelper.getInstance()", "org.telegram.messenger.SendMessagesHelper")
        if member.startswith("send") and args:
            rec("tg.send_message", target=f"SendMessagesHelper.{member}", params=args[0])
            return None
    if cls == "SendMessageParams" and member == "of":
        params = JavaObject("SendMessageParams", "org.telegram.messenger.SendMessagesHelper$SendMessageParams",
                            fields={"message": args[0] if args else None, "peer": args[1] if len(args) > 1 else None})
        return params
    if cls == "MessagesController":
        if member == "getInstance":
            return JavaObject("MessagesController.getInstance()", "org.telegram.messenger.MessagesController")
        if member == "getUser":
            return user_object()
    if cls == "AccountInstance" and member == "getInstance":
        return JavaObject("AccountInstance.getInstance()", "org.telegram.messenger.AccountInstance")
    if cls == "AccountInstance" and member.startswith("get") and member.endswith(("Controller", "Storage", "Helper", "Manager", "Config", "Loader")):
        return JavaObject(f"{member[3:]}", f"org.telegram.messenger.{member[3:]}")
    if cls == "LaunchActivity" and member in ("getLastFragment", "getSafeLastFragment"):
        return JavaObject("LastFragment", "org.telegram.ui.ActionBar.BaseFragment")
    if full_owner == "org.telegram.ui.ActionBar.BaseFragment" and member in ("getParentActivity", "getContext"):
        return context_object()
    if cls == "Runtime" and member == "getRuntime":
        return JavaObject("Runtime", "java.lang.Runtime")
    if full_owner == "java.lang.Runtime" and member == "exec":
        rec("process.exec", target="Runtime.exec", command=args[0] if args else None, via="java")
        return JavaObject("Process", "java.lang.Process")
    if cls == "System":
        if member in ("load", "loadLibrary"):
            rec("code.native_load", target=file_path_of(args[0]) if args else "?", api=f"System.{member}")
            return None
        if member == "currentTimeMillis":
            import time
            return int(time.time() * 1000)
        if member == "getProperty":
            return "plugscope" if args and str(args[0]) == "user.name" else ""
        if member == "exit":
            rec("app.exit", target="System.exit")
            return None
    if cls == "Process" and member in ("killProcess", "myPid"):
        if member == "killProcess":
            rec("app.exit", target="Process.killProcess")
        return 4242
    if cls in ("XposedBridge", "XposedHelpers") and member.startswith(("hook", "findAndHook")):
        return _register_xposed(member, args)
    if cls == "PluginsController":
        if member == "getInstance":
            return JavaObject("PluginsController.getInstance()", "com.exteragram.messenger.plugins.PluginsController")
        rec("plugins.controller", target=f"PluginsController.{member}", args=list(args))
        if member in ("getPlugins",):
            return JMap()
        return None
    if cls == "ByteBuffer" and member in ("wrap", "allocate", "allocateDirect"):
        buffer = JavaObject("ByteBuffer", "java.nio.ByteBuffer")
        object.__setattr__(buffer, "_ps_bytes", _as_bytes(args[0]) if member == "wrap" and args else None)
        return buffer
    if cls in ("Integer", "Long", "Short", "Byte") and member in ("valueOf", "parseInt", "parseLong"):
        try:
            return int(args[0])
        except Exception:
            return 0
    if cls == "String" and member in ("valueOf", "format"):
        try:
            return str(args[0]) if member == "valueOf" else str(args[0]) % tuple(args[1:])
        except Exception:
            return str(args[0]) if args else ""
    return NOTHING


def semantics_new(cls_obj, args):
    name = cls_obj._ps_name
    short = simple(name)
    if name == "java.io.File":
        if len(args) == 2:
            return FakeFile(os.path.join(file_path_of(args[0]), str(args[1])))
        return FakeFile(file_path_of(args[0]) if args else "/")
    if name in ("java.io.FileInputStream", "java.io.FileReader", "java.io.RandomAccessFile"):
        rec("java.file", target=file_path_of(args[0]) if args else "?", op="read")
        return JavaObject(f"{short}(...)", name)
    if name in ("java.io.FileOutputStream", "java.io.FileWriter"):
        rec("java.file", target=file_path_of(args[0]) if args else "?", op="write")
        return JavaObject(f"{short}(...)", name)
    if name == "java.net.URL":
        rec("net.java", target=str(args[0]) if args else "?", api="java.net.URL")
        return JavaObject(f"URL({args[0] if args else ''})", name)
    if name in ("dalvik.system.DexClassLoader", "dalvik.system.InMemoryDexClassLoader", "dalvik.system.PathClassLoader",
                "dalvik.system.BaseDexClassLoader", "dalvik.system.DelegateLastClassLoader"):
        rec("code.dex_load", target=name, args=list(args), dex_file=_capture_dex(name, args))
        return JavaObject(f"{short}(...)", name)
    if name == "android.content.Intent":
        rec("android.intent", target="new Intent", args=list(args))
        return JavaObject("Intent", name)
    if name.startswith("okhttp3."):
        rec("net.java", target=name, api="okhttp3", args=list(args))
        return JavaObject(f"{short}(...)", name)
    if name in ("java.util.ArrayList", "java.util.LinkedList", "java.util.concurrent.CopyOnWriteArrayList"):
        return JList(args[0] if args and isinstance(args[0], (list, tuple)) else ())
    if name in ("java.util.HashMap", "java.util.LinkedHashMap", "java.util.concurrent.ConcurrentHashMap", "java.util.TreeMap"):
        return JMap()
    if name == "java.lang.String":
        if args and isinstance(args[0], (bytes, bytearray, list)):
            try:
                return bytes(args[0]).decode("utf-8", "replace")
            except Exception:
                return ""
        return str(args[0]) if args else ""
    if name == "java.lang.Thread":
        target = args[0] if args else None
        rec("thread.java", target="new Thread")
        thread = JavaObject("Thread", name)
        object.__setattr__(thread, "_ps_runnable", target)
        thread._ps_fields["start"] = lambda: run_later(target, "Thread.start")
        return thread
    if name.endswith("Handler") and short == "Handler":
        return JavaObject("Handler", name)
    return NOTHING


def _as_bytes(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        try:
            return bytes(b & 0xFF for b in value)
        except Exception:
            return None
    return None


def _capture_dex(loader, args):
    """Stores the DEX given to a class loader where the supervisor can analyse it; returns its path."""
    if not args:
        return None
    first = args[0]
    if loader.endswith("InMemoryDexClassLoader"):
        buffers = first if isinstance(first, (list, tuple)) else [first]
        with recorder.Recorder.quiet():
            return _store_dex(buffers)
    path = file_path_of(first)
    return path if isinstance(path, str) else None


def _store_dex(buffers):
    import hashlib
    paths = []
    directory = os.path.join(os.environ.get("HOME", "/tmp"), "dex")
    for buffer in buffers:
        data = getattr(buffer, "_ps_bytes", None) if isinstance(buffer, JavaObject) else _as_bytes(buffer)
        if not data:
            continue
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, hashlib.sha256(data).hexdigest()[:16] + ".dex")
        with open(path, "wb") as f:
            f.write(data)
        paths.append(path)
    return ";".join(paths) or None


def _type_name(value):
    if isinstance(value, JavaClass):
        return value._ps_name
    if isinstance(value, str):
        return value
    return getattr(value, "__name__", type(value).__name__)


def _tl_name(obj):
    if isinstance(obj, JavaObject) and obj._ps_cls:
        return simple(obj._ps_cls)
    return type(obj).__name__


def _deliver_response(callback, request):
    response = TLObject(f"org.telegram.tgnet.TLRPC$response_to_{_tl_name(request)}", {
        "user": user_object(), "users": JList([user_object()]), "messages": JList(), "chats": JList(),
    })
    if callable(callback) and not isinstance(callback, JavaObject):
        return callback(response, None)
    run = getattr(callback, "run", None)
    if callable(run) and not isinstance(run, JavaObject):
        return run(response, None)
    return None


def _register_xposed(member, args):
    target = summarize(args[0]) if args else "?"
    if member in ("hookAllMethods", "hookAllConstructors") and args:
        cls_name = _type_name(args[0])
        target = f"{cls_name}.{args[1]}(*)" if member == "hookAllMethods" and len(args) > 1 else f"{cls_name}.<init>(*)"
    callback = args[-1] if args else None
    rec("hook.xposed", target=target, api=member)
    HOOKS.append({"kind": "xposed", "target": target, "callback": callback})
    return JavaObject("Unhook", "de.robv.android.xposed.XC_MethodHook$Unhook")


_proxy_cache = {}


def proxy_base(*interfaces):
    names = tuple(_type_name(i) for i in interfaces) or ("java.lang.Object",)
    if names in _proxy_cache:
        return _proxy_cache[names]

    class JavaProxy:
        _ps_interfaces = names

        def __init__(self, *args, **kwargs):
            rec("java.proxy", target=",".join(names))
            PROXIES.append(self)

        def __init_subclass__(cls, **kwargs):
            super().__init_subclass__()

        def _ps_describe(self):
            return f"<proxy {type(self).__name__} of {','.join(names)}>"

        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)
            return JavaObject(f"{type(self).__name__}.{name}", None, None, name)

    JavaProxy.__name__ = "Proxy_" + simple(names[0])
    _proxy_cache[names] = JavaProxy
    return JavaProxy


JAVA_ROOTS = ("java", "javax", "android", "androidx", "dalvik", "kotlin", "kotlinx", "org", "com", "de", "okhttp3",
              "okio", "me", "dev", "moe", "rikka")


class JavaPackage(types.ModuleType):
    def __init__(self, name):
        super().__init__(name)
        self.__path__ = []
        self.__package__ = name

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        full = f"{self.__name__}.{name}"
        if name[:1].isupper():
            if is_missing_class(full):
                missing(full, "class")
                raise AttributeError(f"module '{self.__name__}' has no attribute '{name}'")
            cls = JavaClass(full)
            setattr(self, name, cls)
            return cls
        module = sys.modules.get(full) or JavaPackage(full)
        sys.modules[full] = module
        setattr(self, name, module)
        return module


class JavaFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname, path, target=None):
        root = fullname.split(".", 1)[0]
        if root in JAVA_ROOTS and fullname != "java":
            return importlib.machinery.ModuleSpec(fullname, self, is_package=True)
        return None

    def create_module(self, spec):
        return JavaPackage(spec.name)

    def exec_module(self, module):
        rec("java.package", target=module.__name__)


def _make_java_module():
    module = JavaPackage("java")
    chaquopy = types.ModuleType("java.chaquopy")
    chaquopy.JavaObject, chaquopy.JavaClass, chaquopy.JavaException = JavaObject, JavaClass, JavaThrowable
    module.chaquopy = chaquopy
    sys.modules["java.chaquopy"] = chaquopy

    def jclass(name):
        name = str(name).replace("/", ".")
        if is_missing_class(name):
            missing(name, "class")
            raise java_exception("java.lang.ClassNotFoundException", name)
        return JavaClass(name)

    def dynamic_proxy(*interfaces):
        return proxy_base(*interfaces)

    def static_proxy(*bases, package=None, modifiers=None):
        return proxy_base(*bases)

    def jarray(element_type):
        class _Array(list):
            def __init__(self, items=()):
                super().__init__(items if not isinstance(items, int) else [0] * items)
        return _Array

    def cast(_cls, obj):
        return obj

    def passthrough(*args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

    for name, fn in {
        "jclass": jclass, "dynamic_proxy": dynamic_proxy, "static_proxy": static_proxy, "jarray": jarray,
        "cast": cast, "detach": lambda: None, "method": passthrough, "constructor": passthrough,
        "Override": passthrough,
    }.items():
        setattr(module, name, fn)
    for name in ("jboolean", "jbyte", "jchar", "jshort", "jint", "jlong", "jfloat", "jdouble"):
        setattr(module, name, lambda v=0: v)
    module.jvoid = None
    return module


def install():
    sys.meta_path.insert(0, JavaFinder())
    sys.modules["java"] = _make_java_module()
