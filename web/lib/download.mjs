// Where the Windows installer comes from: a public link, or on your own computer the installer file itself.
import { existsSync } from "node:fs";
export const localFile = env => !env.VERCEL && /\.exe$/i.test(env.INSTALLER_FILE || "") && existsSync(/* turbopackIgnore: true */ env.INSTALLER_FILE) ? env.INSTALLER_FILE : "";
export const downloadLink = env => env.DOWNLOAD_URL?.startsWith("https://") ? env.DOWNLOAD_URL : localFile(env) ? "/download" : "";
