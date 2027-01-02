// The preload of every window the Minnex desktop shell opens.
// 1. On minnex-shell://app/ pages (starting, crash, reconnect, About), exposes narrow shell actions.
// 2. On the local app's own loopback origin (http://127.0.0.1:<port>), exposes only the native folder chooser.
// No Node.js or arbitrary Electron APIs are ever exposed, and the main process re-verifies the sender origin.
const { contextBridge, ipcRenderer } = require("electron");

if (location.protocol === "minnex-shell:") {
  contextBridge.exposeInMainWorld(
    "minnexShell",
    Object.freeze({
      restart: () => ipcRenderer.invoke("minnex-shell:restart"),
      quit: () => ipcRenderer.invoke("minnex-shell:quit"),
      openNotices: () => ipcRenderer.invoke("minnex-shell:open-notices"),
      retryRemote: () => ipcRenderer.invoke("minnex-shell:retry-remote"),
      changeConnection: () => ipcRenderer.invoke("minnex-shell:change-connection"),
      useLocalLibrary: () => ipcRenderer.invoke("minnex-shell:use-local-library"),
      archiveDamagedRemoteAndUseLocal: () => ipcRenderer.invoke("minnex-shell:archive-damaged-remote-use-local"),
      tryAgain: () => ipcRenderer.invoke("minnex-shell:try-again"),
      chooseDataFolder: () => ipcRenderer.invoke("minnex-shell:choose-data-folder"),
      resetDataFolder: () => ipcRenderer.invoke("minnex-shell:reset-data-folder"),
      onStartupStatus: (listener) => {
        if (typeof listener !== "function") return () => {};
        const handler = (_event, text) => {
          if (typeof text === "string") listener(text);
        };
        ipcRenderer.on("minnex-shell:startup-status", handler);
        return () => ipcRenderer.removeListener("minnex-shell:startup-status", handler);
      },
    }),
  );
} else if (location.protocol === "http:" && location.hostname === "127.0.0.1") {
  contextBridge.exposeInMainWorld(
    "minnexDesktop",
    Object.freeze({
      pickFolder: (options) => {
        const title = options && typeof options.title === "string" ? options.title.slice(0, 120) : undefined;
        return ipcRenderer.invoke("minnex-desktop:pick-folder", title ? { title } : {});
      },
    }),
  );
}
