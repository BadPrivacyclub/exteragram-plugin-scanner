"""Recording replacements for the exteraGram plugin SDK modules.

The public names of base_plugin, hook_utils, client_utils and the other SDK modules are
provided with the same signatures. Calls are recorded and registered callbacks (hooks,
menu items, settings, dialogs) are kept so the driver can exercise them later. Any name
that is not modelled explicitly resolves to a generic recording stub, so plugins written
against newer SDK versions still import.
"""

import contextlib
import dataclasses
import enum
import importlib.abc
import importlib.machinery
import os
import sys
import threading
import types
from typing import Any, Callable, List, Optional

import javamock
import recorder
from javamock import (FAKE_ROOT, HOOKS, JavaClass, JavaObject, JList, MemberRef, TLObject, file_path_of,
                      run_later, simple)
from recorder import summarize

EVENT_HOOKS = []
MENU_ITEMS = []
SETTINGS_STORE = {}
_settings = {"path": None, "plugin": None}


def load_settings(plugin_id, path):
    """Plugin settings live in plugins/plugin_settings.json keyed by plugin id, as in exteraGram."""
    import json
    _settings.update(path=path, plugin=plugin_id)
    try:
        with open(path, "r", encoding="utf-8") as f:
            SETTINGS_STORE.update(json.load(f).get(plugin_id) or {})
    except (OSError, ValueError, AttributeError):
        pass


def save_settings():
    """Persists settings like exteraGram's plugin_settings module; harness I/O, so not recorded."""
    with recorder.Recorder.quiet():
        _save_settings()


def _save_settings():
    import json
    path, plugin_id = _settings["path"], _settings["plugin"]
    if not path:
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data[plugin_id] = {k: v for k, v in SETTINGS_STORE.items() if isinstance(v, (str, int, float, bool, list, dict, type(None)))}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
DIALOG_CALLBACKS = []
PLUGIN_INSTANCES = []


def rec(kind, **data):
    javamock.rec(kind, **data)


def describe_target(value):
    if isinstance(value, MemberRef):
        return value._ps_describe()
    if isinstance(value, JavaClass):
        return value._ps_name
    return str(summarize(value))


class _StubMeta(type):
    def __getattr__(cls, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return stub_class(f"{cls._ps_qualname}.{name}")


def stub_class(qualname):
    """A class that records construction, attribute access and calls under `qualname`."""

    class Stub(metaclass=_StubMeta):
        _ps_qualname = qualname

        def __init__(self, *args, **kwargs):
            rec("sdk.call", target=qualname, args=list(args) + [f"{k}=" for k in kwargs])

        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)
            return stub_class(f"{qualname}.{name}")

        def __call__(self, *args, **kwargs):
            rec("sdk.call", target=qualname, args=list(args))
            return stub_class(f"{qualname}()")()

        def __iter__(self):
            return iter(())

        def __bool__(self):
            return True

        def _ps_describe(self):
            return f"<sdk {qualname}>"

    Stub.__name__ = qualname.rsplit(".", 1)[-1] or "Stub"
    Stub.__qualname__ = Stub.__name__
    return Stub


class StubModule(types.ModuleType):
    def __init__(self, name, package=False):
        super().__init__(name)
        if package:
            self.__path__ = []

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        value = stub_class(f"{self.__name__}.{name}")
        setattr(self, name, value)
        return value


def module(name, package=False, **attrs):
    mod = StubModule(name, package)
    for key, value in attrs.items():
        setattr(mod, key, value)
    return mod


class HookStrategy(enum.Enum):
    CANCEL = "CANCEL"
    MODIFY = "MODIFY"
    DEFAULT = "DEFAULT"
    MODIFY_FINAL = "MODIFY_FINAL"


@dataclasses.dataclass
class HookResult:
    strategy: HookStrategy = HookStrategy.DEFAULT
    request: Any = None
    response: Any = None
    update: Any = None
    updates: Any = None
    error: Any = None
    params: Any = None


class IntentHookType(enum.Enum):
    BEFORE = 0
    AFTER = 1


class AppEvent(enum.Enum):
    START = "app_start"
    STOP = "app_stop"
    PAUSE = "app_pause"
    RESUME = "app_resume"


class MenuItemType(enum.Enum):
    MESSAGE_CONTEXT_MENU = "message_context_menu"
    DRAWER_MENU = "drawer_menu"
    MAIN_MENU = "main_menu"
    CHAT_ACTION_MENU = "chat_action_menu"
    PROFILE_ACTION_MENU = "profile_action_menu"


@dataclasses.dataclass
class MenuItemData:
    menu_type: Any
    text: str
    on_click: Callable = None
    item_id: Optional[str] = None
    icon: Optional[str] = None
    subtext: Optional[str] = None
    condition: Optional[str] = None
    priority: int = 0
    on_long_click: Optional[Callable] = None


@dataclasses.dataclass
class PluginMetadata:
    id: str = ""
    name: str = ""
    description: str = ""
    author: str = ""
    version: str = ""
    icon: str = ""
    min_version: str = ""
    requirements: List[str] = dataclasses.field(default_factory=list)


class PluginError(Exception):
    def __init__(self, message="", plugin_id=None):
        super().__init__(message)
        self.plugin_id = plugin_id


class XposedHook:
    pass


class MethodReplacement(XposedHook):
    def replace_hooked_method(self, param):
        return None


class MethodHook(XposedHook):
    def before_hooked_method(self, param):
        pass

    def after_hooked_method(self, param):
        pass


class BaseHook(MethodHook):
    def __init__(self, plugin=None, *, before=None, after=None, before_filters=None, after_filters=None):
        self.plugin = plugin
        self.before = before
        self.after = after

    def before_hooked_method(self, param):
        if self.before:
            self.before(param)

    def after_hooked_method(self, param):
        if self.after:
            self.after(param)


@dataclasses.dataclass
class HookFilterData:
    filter_type: str
    arg_index: Optional[int] = None
    or_filters: Any = None
    mvel_expression: Optional[str] = None
    instance_of: Any = None
    object: Any = None


class HookFilter(enum.Enum):
    RESULT_IS_NULL = "result_is_null"
    RESULT_IS_TRUE = "result_is_true"
    RESULT_IS_FALSE = "result_is_false"
    RESULT_NOT_NULL = "result_not_null"

    @property
    def filter_data(self):
        return HookFilterData(self.value)

    @staticmethod
    def Condition(condition, object=None):
        rec("hook.filter", target="Condition", expression=condition)
        return HookFilterData("condition", mvel_expression=condition, object=object)

    @staticmethod
    def Or(*filters):
        return HookFilterData("or", or_filters=list(filters))


def _filter_factory(kind):
    return staticmethod(lambda *args: HookFilterData(kind, *args[:1]))


for _name in ("ResultIsInstanceOf", "ResultEqual", "ResultNotEqual", "ArgumentIsNull", "ArgumentIsTrue",
              "ArgumentIsFalse", "ArgumentNotNull", "ArgumentIsInstanceOf", "ArgumentEqual", "ArgumentNotEqual"):
    setattr(HookFilter, _name, _filter_factory(_name))


def hook_filters(*filters):
    return lambda fn: fn


def fn_hook_filters(field_name):
    return lambda fn: fn


class _Logger:
    def __init__(self, tag="plugin"):
        self.tag = tag
        self.level = None

    def _log(self, level, msg, *args, **kwargs):
        try:
            text = str(msg) % args if args else str(msg)
        except Exception:
            text = str(msg)
        rec("plugin.log", key=text[:200], target=level, message=text)

    def __getattr__(self, name):
        if name in ("verbose", "debug", "info", "warning", "error", "exception", "log", "dump"):
            return lambda msg="", *a, **k: self._log(name, msg, *a)
        if name in ("child",):
            return lambda n: _Logger(f"{self.tag}.{n}")
        if name == "timed":
            return lambda *a, **k: contextlib.nullcontext()
        return lambda *a, **k: None


class _Scope:
    def __init__(self):
        self.stop_event = threading.Event()


class BasePlugin:
    def __init__(self):
        self.id = ""
        self.name = ""
        self.description = ""
        self.author = ""
        self.version = ""
        self.icon = None
        self.min_version = ""
        self.requirements = []
        self.error_message = None
        self.enabled = False
        self.initialized = False
        self._lifecycle = _Scope()
        PLUGIN_INSTANCES.append(self)

    @property
    def stop_event(self):
        return self._lifecycle.stop_event

    def register_cleanup(self, cleanup):
        rec("plugin.cleanup", target="register_cleanup")
        return cleanup

    def on_plugin_load(self):
        pass

    def on_plugin_unload(self):
        pass

    def create_settings(self):
        return []

    def on_app_event(self, event_type):
        pass

    def pre_request_hook(self, request_name, account, request):
        return HookResult()

    def post_request_hook(self, request_name, account, response, error):
        return HookResult()

    def on_update_hook(self, update_name, account, update):
        return HookResult()

    def on_updates_hook(self, container_name, account, updates):
        return HookResult()

    def on_send_message_hook(self, account, params):
        return HookResult()

    def add_hook(self, name, match_substring=False, priority=0):
        rec("hook.event", target=str(name), substring=bool(match_substring), priority=priority)
        EVENT_HOOKS.append(str(name))

    def add_on_send_message_hook(self, priority=0):
        self.add_hook("send_message_hook", False, priority)

    def remove_hook(self, name):
        rec("hook.remove", target=str(name))

    def add_file_hook(self, file_info):
        rec("hook.file", target=str(getattr(file_info, "ext", summarize(file_info))))
        return "secret"

    def remove_file_hook(self, ext, secret):
        pass

    def add_intent_hook(self, info, type=None):
        rec("hook.intent", target=str(summarize(info)))
        return stub_class("IntentsManager.HandlerHandle")()

    def remove_intent_hook(self, handler_id):
        pass

    def get_setting(self, key, default=None):
        return SETTINGS_STORE.get(key, default)

    def set_setting(self, key, value, reload_settings=False):
        SETTINGS_STORE[key] = value
        rec("plugin.setting", target=str(key), value=value)
        save_settings()

    def export_settings(self):
        return dict(SETTINGS_STORE)

    def import_settings(self, settings, reload_settings=True):
        SETTINGS_STORE.update(settings or {})

    def _register_xposed(self, api, target, xposed_hook, before, after):
        callback = xposed_hook if xposed_hook is not None else BaseHook(self, before=before, after=after)
        rec("hook.xposed", target=target, api=api)
        HOOKS.append({"kind": "xposed", "target": target, "callback": callback})
        return JavaObject("Unhook", "de.robv.android.xposed.XC_MethodHook$Unhook")

    def hook_method(self, method_or_constructor, xposed_hook=None, priority=None, *, before=None, after=None,
                    before_filters=None, after_filters=None):
        if method_or_constructor is None:
            return None
        return self._register_xposed("hook_method", describe_target(method_or_constructor), xposed_hook, before, after)

    def hook_all_methods(self, hook_class, method_name, xposed_hook=None, priority=None, *, before=None, after=None,
                         before_filters=None, after_filters=None):
        target = f"{describe_target(hook_class)}.{method_name}(*)"
        return [self._register_xposed("hook_all_methods", target, xposed_hook, before, after)]

    def hook_all_constructors(self, hook_class, xposed_hook=None, priority=None, *, before=None, after=None,
                              before_filters=None, after_filters=None):
        target = f"{describe_target(hook_class)}.<init>(*)"
        return [self._register_xposed("hook_all_constructors", target, xposed_hook, before, after)]

    def unhook_method(self, unhook):
        rec("hook.remove", target="xposed")

    def _partial(self, api, target, callback):
        rec("hook.partial", target=target, api=api)
        HOOKS.append({"kind": "partial", "target": target, "callback": callback})
        return JavaObject("HookHandle", "com.exteragram.hook.HookHandle")

    def hook_call_site(self, in_method, callee, callback, occurrence=-1, priority=None):
        return self._partial("call_site", f"{describe_target(callee)} in {describe_target(in_method)}", callback)

    def hook_field_read(self, in_method, field, callback, occurrence=-1, priority=None):
        return self._partial("field_read", f"{describe_target(field)} in {describe_target(in_method)}", callback)

    def hook_field_write(self, in_method, field, callback, occurrence=-1, priority=None):
        return self._partial("field_write", f"{describe_target(field)} in {describe_target(in_method)}", callback)

    def hook_string_constant(self, in_method, text, callback, occurrence=-1, priority=None):
        return self._partial("string_constant", f"{text!r} in {describe_target(in_method)}", callback)

    def hook_return_value(self, in_method, callback, occurrence=-1, priority=None):
        return self._partial("return_value", f"return of {describe_target(in_method)}", callback)

    def unhook_partial(self, handle):
        pass

    @property
    def logger(self):
        return _Logger(self.id or "plugin")

    def log(self, message):
        rec("plugin.log", key=str(message)[:200], target="log", message=str(message))

    def client(self, account=None):
        return stub_class("client_utils.AccountClient")()

    def add_menu_item(self, menu_item_data):
        menu_type = getattr(getattr(menu_item_data, "menu_type", None), "value", summarize(getattr(menu_item_data, "menu_type", None)))
        rec("ui.menu", target=str(menu_type), text=getattr(menu_item_data, "text", None))
        MENU_ITEMS.append(menu_item_data)
        return getattr(menu_item_data, "item_id", None) or f"item{len(MENU_ITEMS)}"

    def remove_menu_item(self, item_id):
        return True

    @classmethod
    def _findPluginClass(cls, module):
        return None


def _hook_utils():
    def find_class(class_name):
        rec("java.reflect", target=str(class_name), op="find_class")
        if javamock.is_missing_class(str(class_name)):
            javamock.missing(str(class_name), "class")
            return None
        return JavaClass(str(class_name))

    def java_class(clazz):
        return clazz if isinstance(clazz, JavaClass) else JavaClass(describe_target(clazz))

    def get_method(clazz, method_name, *param_types):
        owner = describe_target(clazz)
        rec("java.reflect", target=f"{owner}.{method_name}", op="get_method")
        if clazz is None or javamock.member_info(owner, str(method_name)) is None:
            javamock.missing(f"{owner}.{method_name}")
            return None
        return MemberRef(owner, str(method_name), "Method", [describe_target(p) for p in param_types])

    def get_constructor(clazz, *param_types):
        return MemberRef(describe_target(clazz), "<init>", "Constructor", [describe_target(p) for p in param_types])

    def get_field(clazz, field_name):
        rec("java.reflect", target=f"{describe_target(clazz)}#{field_name}", op="get_field")
        if clazz is None or javamock.member_info(describe_target(clazz), str(field_name)) is None:
            javamock.missing(f"{describe_target(clazz)}#{field_name}")
            return None
        return MemberRef(describe_target(clazz), str(field_name), "Field")

    def get_private_field(obj, field_name):
        owner = obj._ps_class_name() if isinstance(obj, JavaObject) else type(obj).__name__
        rec("java.reflect", target=f"{simple(owner)}#{field_name}", op="get_private_field")
        return getattr(obj, field_name) if isinstance(obj, JavaObject) else None

    def set_private_field(obj, field_name, new_value):
        owner = obj._ps_class_name() if isinstance(obj, JavaObject) else type(obj).__name__
        rec("java.reflect", target=f"{simple(owner)}#{field_name}", op="set_private_field", value=new_value)
        return True

    def get_static_private_field(clazz, field_name):
        rec("java.reflect", target=f"{describe_target(clazz)}#{field_name}", op="get_static_private_field")
        return JavaObject(f"{describe_target(clazz)}.{field_name}", None)

    def set_static_private_field(clazz, field_name, new_value):
        rec("java.reflect", target=f"{describe_target(clazz)}#{field_name}", op="set_static_private_field", value=new_value)
        return True

    return module("hook_utils", find_class=find_class, java_class=java_class, get_method=get_method,
                  get_constructor=get_constructor, get_field=get_field, get_private_field=get_private_field,
                  set_private_field=set_private_field, get_static_private_field=get_static_private_field,
                  set_static_private_field=set_static_private_field)


def _client_utils():
    def send_request(request, fn=None, *, account=None):
        rec("tg.request", target=javamock._tl_name(request), request=request, via="client_utils.send_request")
        if fn is not None:
            run_later(lambda: javamock._deliver_response(fn, request), "tg.response")
        return 1

    def send_message(params, parse_mode=None, *, account=None):
        rec("tg.send_message", target="client_utils.send_message", params=params)

    def make_sender(kind):
        def sender(peer=None, *args, **kwargs):
            rec("tg.send_message", target=f"client_utils.{kind}", peer=peer, args=list(args))
        return sender

    def controller(name, cls):
        return lambda account=None: JavaObject(f"{name}()", cls)

    def run_on_queue(fn, queue_name="pluginsQueue", delay=0):
        run_later(fn, f"run_on_queue:{queue_name}", delay)

    @contextlib.contextmanager
    def account_scope(account):
        yield

    class RequestCallback(javamock.proxy_base(JavaClass("org.telegram.tgnet.RequestDelegate"))):
        def __init__(self, fn):
            super().__init__()
            self.fn = fn

        def run(self, response, error):
            return self.fn(response, error)

    mod = module(
        "client_utils", send_request=send_request, send_message=send_message, run_on_queue=run_on_queue,
        account_scope=account_scope, RequestCallback=RequestCallback,
        get_selected_account=lambda: 0, get_hook_account=lambda: 0,
        get_last_fragment=lambda: JavaObject("LastFragment", "org.telegram.ui.ActionBar.BaseFragment"),
        get_queue_by_name=lambda name: JavaObject(f"Queue({name})", "org.telegram.messenger.DispatchQueue"),
        get_user_config=lambda account=None: JavaObject("UserConfig", "org.telegram.messenger.UserConfig"),
        get_media_controller=lambda: JavaObject("MediaController", "org.telegram.messenger.MediaController"),
        edit_message=lambda *a, **k: rec("tg.send_message", target="client_utils.edit_message", args=list(a)),
        PLUGINS_QUEUE="pluginsQueue", GLOBAL_QUEUE="globalQueue", STAGE_QUEUE="stageQueue",
    )
    for kind in ("send_text", "send_photo", "send_document", "send_video", "send_audio"):
        setattr(mod, kind, make_sender(kind))
    for name, cls in {
        "get_account_instance": "AccountInstance", "get_messages_controller": "MessagesController",
        "get_contacts_controller": "ContactsController", "get_media_data_controller": "MediaDataController",
        "get_connections_manager": "ConnectionsManager", "get_location_controller": "LocationController",
        "get_notifications_controller": "NotificationsController", "get_messages_storage": "MessagesStorage",
        "get_send_messages_helper": "SendMessagesHelper", "get_file_loader": "FileLoader",
        "get_secret_chat_helper": "SecretChatHelper", "get_download_controller": "DownloadController",
        "get_notifications_settings": "NotificationsSettings", "get_notification_center": "NotificationCenter",
    }.items():
        pkg = "org.telegram.tgnet." if cls == "ConnectionsManager" else "org.telegram.messenger."
        setattr(mod, name, controller(cls, pkg + cls))
    return mod


def _android_utils():
    class OnClickListener(javamock.proxy_base(JavaClass("android.view.View$OnClickListener"))):
        def __init__(self, fn):
            super().__init__()
            self.fn = fn
            DIALOG_CALLBACKS.append(lambda: fn(JavaObject("View", "android.view.View")))

        def onClick(self, view):
            return self.fn(view)

    class OnLongClickListener(OnClickListener):
        def onLongClick(self, view):
            self.fn(view)
            return True

    def run_on_ui_thread(func, delay=0):
        run_later(func, "run_on_ui_thread", delay)

    def log(data):
        rec("plugin.log", key=str(summarize(data))[:200], target="log", message=str(summarize(data)))

    def copy_to_clipboard(text):
        rec("clipboard.write", target="copy_to_clipboard", value=text)

    def R(fn):
        return fn

    return module("android_utils", OnClickListener=OnClickListener, OnLongClickListener=OnLongClickListener,
                  run_on_ui_thread=run_on_ui_thread, log=log, copy_to_clipboard=copy_to_clipboard, R=R)


def _setting_class(name, fields, setting_type):
    def __init__(self, *args, **kwargs):
        values = dict(zip(fields, args))
        values.update(kwargs)
        for f in fields:
            setattr(self, f, values.get(f))
        self.type = setting_type

    def __repr__(self):
        return f"{name}({getattr(self, 'key', None) or getattr(self, 'text', '')})"

    return type(name, (), {"__init__": __init__, "__repr__": __repr__, "_ps_fields": fields})


def _ui():
    settings = module(
        "ui.settings",
        Switch=_setting_class("Switch", ("key", "text", "default", "subtext", "icon", "on_change", "on_long_click", "link_alias"), "switch"),
        Selector=_setting_class("Selector", ("key", "text", "default", "items", "icon", "on_change", "on_long_click", "link_alias"), "selector"),
        Input=_setting_class("Input", ("key", "text", "default", "subtext", "icon", "on_change", "on_long_click", "link_alias"), "input"),
        Text=_setting_class("Text", ("text", "subtext", "icon", "accent", "red", "on_click", "create_sub_fragment", "on_long_click", "link_alias"), "text"),
        Header=_setting_class("Header", ("text",), "header"),
        Divider=_setting_class("Divider", ("text",), "divider"),
        EditText=_setting_class("EditText", ("key", "hint", "default", "multiline", "max_length", "mask", "on_change"), "edit_text"),
        Custom=_setting_class("Custom", ("item", "view", "factory", "factory_args", "on_click", "on_long_click", "create_sub_fragment", "link_alias"), "custom"),
    )

    class BulletinHelper(metaclass=_StubMeta):
        _ps_qualname = "ui.bulletin.BulletinHelper"

        @classmethod
        def _show(cls, kind, *args, **kwargs):
            rec("ui.bulletin", target=kind, args=list(args))
            for value in list(args) + list(kwargs.values()):
                if callable(value) and not isinstance(value, (str, JavaObject)):
                    DIALOG_CALLBACKS.append(value)

    for kind in ("show_info", "show_error", "show_success", "show_simple", "show_two_line", "show_with_button",
                 "show_undo", "show_copied_to_clipboard", "show_link_copied", "show_file_saved_to_gallery",
                 "show_file_saved_to_downloads"):
        setattr(BulletinHelper, kind, classmethod(lambda cls, *a, _k=kind, **kw: cls._show(_k, *a, **kw)))
    bulletin = module("ui.bulletin", BulletinHelper=BulletinHelper)

    class AlertDialogBuilder:
        ALERT_TYPE_MESSAGE = 0
        ALERT_TYPE_SPINNER = 3
        ALERT_TYPE_LOADING = 2
        BUTTON_POSITIVE = -1
        BUTTON_NEGATIVE = -2
        BUTTON_NEUTRAL = -3

        def __init__(self, *args, **kwargs):
            rec("ui.dialog", target="AlertDialogBuilder")

        def __getattr__(self, name):
            if name.startswith("__"):
                raise AttributeError(name)

            def method(*args, **kwargs):
                if name in ("set_title", "set_message"):
                    rec("ui.dialog", target=name, text=args[0] if args else None)
                for value in list(args) + list(kwargs.values()):
                    if callable(value) and not isinstance(value, (str, JavaObject)):
                        DIALOG_CALLBACKS.append(lambda v=value: v(self, 0))
                return self
            return method

    alert = module("ui.alert", AlertDialogBuilder=AlertDialogBuilder)
    ui = module("ui", package=True, settings=settings, bulletin=bulletin, alert=alert)
    return {"ui": ui, "ui.settings": settings, "ui.bulletin": bulletin, "ui.alert": alert}


def _file_utils():
    dirs = {
        "get_plugins_dir": f"{FAKE_ROOT}/files/plugins", "get_cache_dir": f"{FAKE_ROOT}/cache",
        "get_files_dir": f"{FAKE_ROOT}/files",
        "get_images_dir": "/storage/emulated/0/Android/data/com.exteragram.messenger/files/exteraGram/exteraGram Images",
        "get_videos_dir": "/storage/emulated/0/Android/data/com.exteragram.messenger/files/exteraGram/exteraGram Video",
        "get_audios_dir": "/storage/emulated/0/Android/data/com.exteragram.messenger/files/exteraGram/exteraGram Audio",
        "get_documents_dir": "/storage/emulated/0/Android/data/com.exteragram.messenger/files/exteraGram/exteraGram Files",
    }
    mod = module("file_utils")
    for name, path in dirs.items():
        setattr(mod, name, lambda p=path: p)

    def read_file(file_path):
        try:
            with open(file_path_of(file_path), "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def read_file_bytes(file_path):
        try:
            with open(file_path_of(file_path), "rb") as f:
                return f.read()
        except OSError:
            return None

    def write_file(file_path, content):
        try:
            with open(file_path_of(file_path), "w", encoding="utf-8") as f:
                f.write(content)
        except OSError:
            pass

    def write_file_bytes(file_path, content):
        try:
            with open(file_path_of(file_path), "wb") as f:
                f.write(content)
        except OSError:
            pass

    def delete_file(file_path):
        try:
            os.remove(file_path_of(file_path))
            return True
        except OSError:
            return False

    def list_dir(path, *args, **kwargs):
        try:
            return sorted(os.listdir(file_path_of(path)))
        except OSError:
            return []

    mod.read_file, mod.read_file_bytes, mod.write_file, mod.write_file_bytes = read_file, read_file_bytes, write_file, write_file_bytes
    mod.delete_file, mod.list_dir = delete_file, list_dir
    mod.ensure_dir_exists = lambda p: os.makedirs(file_path_of(p), exist_ok=True)
    return mod


def _plugin_settings():
    return module(
        "plugin_settings",
        get_setting=lambda pid, key, default=None: SETTINGS_STORE.get(key, default),
        set_setting=lambda pid, key, value: SETTINGS_STORE.__setitem__(key, value),
        get_all_settings=lambda pid: dict(SETTINGS_STORE),
        set_all_settings=lambda pid, settings: SETTINGS_STORE.update(settings or {}),
        clear_settings=lambda pid: SETTINGS_STORE.clear(),
    )


def _log_utils():
    class LogLevel(enum.IntEnum):
        VERBOSE = 2
        DEBUG = 3
        INFO = 4
        WARNING = 5
        ERROR = 6

    return module("log_utils", Logger=_Logger, LogLevel=LogLevel, get_logger=lambda name=None: _Logger(name or "plugin"),
                  dump=lambda obj, *a, **k: str(summarize(obj)))


def _markdown_utils():
    @dataclasses.dataclass
    class ParsedMessage:
        text: str
        entities: list

    return module("markdown_utils", ParsedMessage=ParsedMessage,
                  parse_markdown=lambda text: ParsedMessage(str(text), []))


def _elyx():
    class SettingsController:
        def __init__(self, *args):
            pass

        def get(self, key, default=None):
            return SETTINGS_STORE.get(key, default)

        def set(self, key, value, *args):
            SETTINGS_STORE[key] = value

        def __getitem__(self, key):
            return SETTINGS_STORE.get(key)

        def __setitem__(self, key, value):
            SETTINGS_STORE[key] = value

    class Strings(dict):
        def __missing__(self, key):
            return str(key)

        def __getattr__(self, key):
            if key.startswith("__"):
                raise AttributeError(key)
            return str(key)

    def get_environment():
        import elyx_env
        return elyx_env.ENV

    def gen(java_iface, method_name, has_return=False):
        def factory(fn):
            obj = javamock.proxy_base(java_iface)()
            setattr(obj, method_name, fn)
            DIALOG_CALLBACKS.append(lambda: fn(JavaObject("View", "android.view.View")) if method_name == "onClick" else fn())
            return obj
        return factory

    attrs = dict(SettingsController=SettingsController, Strings=Strings, get_environment=get_environment,
                 gen=gen, gen2=gen, LazyDict=dict,
                 mvel_execute=lambda expr, *a, **k: rec("java.mvel", target=str(expr)[:200]),
                 import_module=lambda name, package=None: __import__(name))
    for name in ("OnClickListener", "Runnable", "Callback", "Callback2", "Callback3", "CallbackReturn"):
        attrs[name] = lambda fn, _n=name: fn
    return attrs


SDK_TOP_LEVEL = {
    "base_plugin", "hook_utils", "client_utils", "android_utils", "ui", "file_utils", "markdown_utils", "log_utils",
    "plugin_settings", "intents", "extera_utils", "elyx", "elyxcore", "_sdk_version", "dev_server",
}


def build_modules():
    base = module(
        "base_plugin", BasePlugin=BasePlugin, HookResult=HookResult, HookStrategy=HookStrategy, AppEvent=AppEvent,
        MenuItemType=MenuItemType, MenuItemData=MenuItemData, PluginMetadata=PluginMetadata, PluginError=PluginError,
        XposedHook=XposedHook, MethodHook=MethodHook, MethodReplacement=MethodReplacement, BaseHook=BaseHook,
        HookFilter=HookFilter, HookFilterData=HookFilterData, hook_filters=hook_filters,
        fn_hook_filters=fn_hook_filters, IntentHookType=IntentHookType,
    )
    mods = {
        "base_plugin": base, "hook_utils": _hook_utils(), "client_utils": _client_utils(),
        "android_utils": _android_utils(), "file_utils": _file_utils(), "plugin_settings": _plugin_settings(),
        "log_utils": _log_utils(), "markdown_utils": _markdown_utils(),
        "intents": module("intents"), "extera_utils": module("extera_utils", package=True),
        "_sdk_version": module("_sdk_version", __version__="1.4.6.5", version=(1, 4, 6, 5), __beta__=False),
    }
    mods.update(_ui())
    elyx_attrs = _elyx()
    mods["elyx"] = module("elyx", **elyx_attrs)
    mods["elyxcore"] = module("elyxcore", package=True, **elyx_attrs)
    return mods


SDK_FILE_ROOT = "/data/user/0/com.exteragram.messenger/files/plugins-sdk"


class SdkFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, modules):
        self.modules = modules
        for name, mod in modules.items():
            path = name.replace(".", "/")
            if getattr(mod, "__path__", None) is not None:
                mod.__file__ = f"{SDK_FILE_ROOT}/{path}/__init__.pyc"
                mod.__path__ = [f"{SDK_FILE_ROOT}/{path}"]
            else:
                mod.__file__ = f"{SDK_FILE_ROOT}/{path}.pyc"

    def find_spec(self, fullname, path, target=None):
        if fullname in self.modules or fullname.split(".", 1)[0] in SDK_TOP_LEVEL:
            return importlib.machinery.ModuleSpec(fullname, self, is_package=True)
        return None

    def create_module(self, spec):
        return self.modules.get(spec.name) or StubModule(spec.name, package=True)

    def exec_module(self, module_obj):
        rec("sdk.import", target=module_obj.__name__)


def install(plugin_id=None, settings_path=None):
    if settings_path:
        load_settings(plugin_id, settings_path)
    modules = build_modules()
    sys.meta_path.insert(0, SdkFinder(modules))
    return modules
