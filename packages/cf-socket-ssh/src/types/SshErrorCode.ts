/**
 * Machine-readable error categories produced by the SSH-2 client.
 */
export enum SshErrorCode {
  ConnectionFailed = "CONNECTION_FAILED",
  ProtocolError = "PROTOCOL_ERROR",
  UnsupportedAlgorithm = "UNSUPPORTED_ALGORITHM",
  InvalidKey = "INVALID_KEY",
  HostKeyRejected = "HOST_KEY_REJECTED",
  AuthenticationFailed = "AUTHENTICATION_FAILED",
  ChannelOpenFailed = "CHANNEL_OPEN_FAILED",
  ChannelRequestFailed = "CHANNEL_REQUEST_FAILED",
  IntegrityError = "INTEGRITY_ERROR",
  Disconnected = "DISCONNECTED",
  Closed = "CLOSED",
  Timeout = "TIMEOUT",
}
