// How minnex-desktop pack builds Minnex Hello.
//
// MINNEX_HELLO_VARIANT=two builds Minnex Hello Two, a second app for the shared-services proof.
// MINNEX_HELLO_SERVICES=<folder> makes the build carry the shared services: the folder holds the Minnex Node and Minnex
// User archives (tools/package.mjs of minnex.node, scripts/package.mjs of minnex.user) and services.json, which
// "minnex-desktop services pin --from <folder> --pins <folder>/services.json" writes from them. A real app keeps its
// services.json in its repository, and its release workflow fetches the pinned archives.
const two = process.env.MINNEX_HELLO_VARIANT === 'two'
const services = process.env.MINNEX_HELLO_SERVICES

export default {
  builder: {
    app: two ? 'hellotwo' : 'hello',
    productName: two ? 'Minnex Hello Two' : 'Minnex Hello',
    output: two ? 'release-two' : 'release',
    copyright: 'Copyright (c) 2026 Tjalve Aarflot',
    homepage: 'https://github.com/ZarK/minnex.core/tree/main/packages/desktop',
    maintainer: 'Tjalve Aarflot <tjalve.github@proton.me>',
    files: ['main.mjs', 'server.mjs', 'cli.mjs', 'paths.mjs', 'registry.mjs', 'identity.mjs', 'package.json', 'icons/icon.ico', 'icons/icon.png'],
    notices: 'build/notices',
    electronDist: 'node_modules/electron/dist',
    // The CLI shim (minnex-hello call, mcp) runs cli.mjs with this program's own Node.js, which needs the runAsNode
    // fuse. Minnex Hello accepts that; an app without a CLI leaves the fuse off.
    runAsNode: true,
    // The releases of this repository are the update feed: the build writes app-update.yml and the update files.
    updates: { owner: 'ZarK', repo: 'minnex.core' },
  },
  cli: { entry: 'cli.mjs' },
  ...(services ? { services: { pins: `${services}/services.json`, from: services } } : {}),
  asar: {
    required: ['main.mjs', 'server.mjs', 'cli.mjs', 'node_modules/@tjalve/minnex-desktop/assets/shell-preload.cjs'],
    forbiddenPrefixes: ['build/', 'release/', 'release-two/', 'proof/'],
  },
}
