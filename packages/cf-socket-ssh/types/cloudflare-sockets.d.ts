declare module "cloudflare:sockets" {
  export const connect: import("../src/types/CloudflareSocketLike.js").CloudflareSocketConnectFn;
}
