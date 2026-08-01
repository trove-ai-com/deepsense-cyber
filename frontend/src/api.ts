// Shared HTTP error type for the reasoning API clients. Trimmed from the
// deepsense-core-engine frontend api.ts — the reasoning UI uses only ApiError.
export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}