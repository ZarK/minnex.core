import path from 'node:path'

// Minnex Hello is built twice for the shared-services proof: Minnex Hello, and Minnex Hello Two, a second
// app that carries the same services (MINNEX_HELLO_VARIANT=two when packing). Each build knows which one it is from its
// program's name, which the installer gives it, so the server and the CLI agree with the shell.
export function helloIdentity(execPath = process.execPath, env = process.env) {
  const two = env.MINNEX_DESKTOP_APP === 'hellotwo' || path.basename(execPath).startsWith('Minnex Hello Two') || path.basename(execPath).startsWith('minnex-hellotwo')
  return two
    ? { app: 'hellotwo', productName: 'Minnex Hello Two', folderName: 'Minnex Hello Two Example', linuxFolderName: 'minnex-hellotwo-example' }
    : { app: 'hello', productName: 'Minnex Hello', folderName: 'Minnex Hello Example', linuxFolderName: 'minnex-hello-example' }
}
