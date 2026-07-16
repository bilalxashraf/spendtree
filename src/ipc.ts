import { request as httpRequest } from "node:http";
import { SpendTreeError } from "./errors.js";

interface DaemonEnvelope<T> {
  ok: boolean;
  result?: T;
  error?: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

export async function callDaemon<T>(
  socketPath: string,
  capability: string,
  path: string,
  payload?: unknown,
): Promise<T> {
  const body = payload === undefined ? undefined : JSON.stringify(payload);
  return new Promise<T>((resolve, reject) => {
    const request = httpRequest(
      {
        socketPath,
        path,
        method: body === undefined ? "GET" : "POST",
        headers: {
          Authorization: `Bearer ${capability}`,
          Accept: "application/json",
          ...(body === undefined
            ? {}
            : {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(body, "utf8"),
              }),
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 2 * 1024 * 1024) {
            request.destroy(new Error("Daemon response exceeded 2 MiB"));
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () => {
          try {
            const envelope = JSON.parse(Buffer.concat(chunks).toString("utf8")) as DaemonEnvelope<T>;
            if (!envelope.ok || envelope.result === undefined) {
              reject(
                new SpendTreeError(
                  (envelope.error?.code ?? "INTERNAL_ERROR") as ConstructorParameters<typeof SpendTreeError>[0],
                  envelope.error?.message ?? `Daemon returned HTTP ${response.statusCode ?? 500}`,
                  envelope.error?.details,
                ),
              );
              return;
            }
            resolve(envelope.result);
          } catch (error) {
            reject(error);
          }
        });
      },
    );
    request.on("error", reject);
    if (body !== undefined) request.write(body);
    request.end();
  });
}
