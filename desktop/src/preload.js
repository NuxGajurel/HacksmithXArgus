import { contextBridge, ipcRenderer } from "electron";
import { exposeClerkBridge } from "@clerk/electron/preload";
exposeClerkBridge();
const call = name => (...a) => ipcRenderer.invoke("argus:" + name, ...a);
contextBridge.exposeInMainWorld("argusDesktop", {
  state: call("state"), settings: call("settings"), signIn: call("sign-in"), signOut: call("sign-out"), folderScan: call("folder-scan"),
  pdf: call("pdf"), upgrade: call("upgrade"), openData: call("open-data"), extension: call("extension"), updateCheck: call("update-check"), updateInstall: call("update-install"), theme: call("theme"),
  onChange: f => { ipcRenderer.on("argus:changed", (_e, s) => f(s)); },
});
