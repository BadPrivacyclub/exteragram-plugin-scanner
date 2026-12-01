__id__ = "plugscope_snapshot"
__name__ = "PlugScope Snapshot"
__description__ = "Temporary read-only export for a PlugScope audit. PlugScope removes it right after the export."
__author__ = "PlugScope"
__version__ = "1.0"

import json
import os
import shutil
import traceback

from base_plugin import BasePlugin
from com.exteragram.messenger.plugins import PluginsController
from org.telegram.messenger import ApplicationLoader

MAX_FILE = 64 * 1024 * 1024


def _field(obj, name):
    field = obj.getClass().getDeclaredField(name)
    field.setAccessible(True)
    return field.get(obj)


def _text(value):
    return None if value is None else str(value)


class PlugScopeSnapshot(BasePlugin):
    """Copies installed plugin sources and the live hook registry to exteraGram's external files folder."""

    def on_plugin_load(self):
        context = ApplicationLoader.applicationContext
        out = os.path.join(context.getExternalFilesDir(None).getAbsolutePath(), "plugscope_export")
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(os.path.join(out, "sources"))
        os.makedirs(os.path.join(out, "elyx"))
        state = {"plugins": {}, "hooks": {}, "menu_items": [], "exported": [], "errors": []}
        controller = PluginsController.getInstance()
        try:
            self._export_sources(controller, out, state)
        except Exception:
            state["errors"].append(traceback.format_exc())
        try:
            self._export_state(controller, state)
        except Exception:
            state["errors"].append(traceback.format_exc())
        with open(os.path.join(out, "state.json"), "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=1)
        with open(os.path.join(out, "done.json"), "w", encoding="utf-8") as f:
            json.dump({"ok": not state["errors"]}, f)

    def _export_sources(self, controller, out, state):
        plugins_dir = controller.getPluginsDir().getAbsolutePath()
        for name in sorted(os.listdir(plugins_dir)):
            path = os.path.join(plugins_dir, name)
            if not name.endswith(".py") or name == __id__ + ".py" or not os.path.isfile(path):
                continue
            if os.path.getsize(path) <= MAX_FILE:
                shutil.copyfile(path, os.path.join(out, "sources", name[:-3] + ".plugin"))
                state["exported"].append(name[:-3])
        elyx_dir = os.path.join(plugins_dir, "ElyxPlugins")
        if os.path.isdir(elyx_dir):
            for plugin_id in sorted(os.listdir(elyx_dir)):
                source = os.path.join(elyx_dir, plugin_id)
                if os.path.isdir(source) and not plugin_id.endswith("_backup"):
                    shutil.make_archive(os.path.join(out, "elyx", plugin_id), "zip", source)
                    os.rename(os.path.join(out, "elyx", plugin_id + ".zip"), os.path.join(out, "elyx", plugin_id + ".elyx"))
                    state["exported"].append(plugin_id)

    def _export_state(self, controller, state):
        for entry in controller.getPlugins().entrySet().toArray():
            plugin = entry.getValue()
            error = plugin.getError()
            state["plugins"][str(entry.getKey())] = {
                "name": _text(plugin.getName()), "version": _text(plugin.getVersion()),
                "enabled": bool(plugin.isEnabled()), "engine": _text(plugin.getEngine()),
                "error": _text(error.getMessage()) if error is not None else None,
            }
        for entry in _field(controller, "hooks").entrySet().toArray():
            items = []
            for record in entry.getValue().toArray():
                kind = record.getClass().getSimpleName()
                item = {"kind": kind}
                if kind == "XposedHookRecord":
                    member = record.getHookedMember()
                    item["target"] = _text(member)
                elif kind == "EventHookRecord":
                    item["target"] = _text(record.getHookName())
                    item["substring"] = bool(record.isMatchSubstring())
                    item["priority"] = int(record.getPriority())
                else:
                    item["target"] = kind
                items.append(item)
            state["hooks"][str(entry.getKey())] = items
        for record in _field(controller, "menuItemsById").values().toArray():
            state["menu_items"].append({
                "plugin": _text(record.getPluginId()), "type": _text(record.getMenuType()), "text": _text(record.getText()),
            })
