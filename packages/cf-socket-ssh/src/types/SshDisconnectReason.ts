/**
 * SSH-2 disconnect reason codes defined by RFC 4253 section 11.1.
 */
export enum SshDisconnectReason {
  HostNotAllowedToConnect = 1,
  ProtocolError = 2,
  KeyExchangeFailed = 3,
  MacError = 5,
  ServiceNotAvailable = 7,
  ProtocolVersionNotSupported = 8,
  HostKeyNotVerifiable = 9,
  ConnectionLost = 10,
  ByApplication = 11,
  NoMoreAuthMethodsAvailable = 14,
}
