export class ToolError extends Error {
  constructor(readonly code: string, message: string, readonly help: string, readonly retryAfterSeconds?: number) {
    super(message)
  }
}

export class UpstreamError extends ToolError {
  constructor(code: string, message: string, help: string, retryAfterSeconds: number | undefined, readonly status: number, readonly reason: string, readonly vendorShaped = false) {
    super(code, message, help, retryAfterSeconds)
  }
}
