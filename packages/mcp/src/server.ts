/**
 * Minimal MCP server over stdio.
 *
 * MCP is JSON-RPC 2.0 with newline-delimited messages on stdin/stdout. This
 * implementation covers the three methods a tools-only server needs
 * (`initialize`, `tools/list`, `tools/call`) plus `ping`, and answers unknown
 * methods with the standard `-32601` error. Notifications (no `id`) never get a
 * response.
 */

import { TOOLS, callTool, type ToolContext } from "./tools.js";

export const PROTOCOL_VERSION = "2024-11-05";
export const SERVER_NAME = "aegispq-mcp";
export const SERVER_VERSION = "0.1.0";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: number | string | null;
  method: string;
  params?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: number | string | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export async function handleRequest(
  request: JsonRpcRequest,
  ctx: ToolContext,
): Promise<JsonRpcResponse | null> {
  const isNotification = request.id === undefined || request.id === null;
  const id = request.id ?? null;

  try {
    switch (request.method) {
      case "initialize":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          },
        };
      case "notifications/initialized":
      case "notifications/cancelled":
        return null;
      case "ping":
        return { jsonrpc: "2.0", id, result: {} };
      case "tools/list":
        return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
      case "tools/call": {
        const params = (request.params ?? {}) as {
          name?: string;
          arguments?: Record<string, unknown>;
        };
        if (!params.name) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "tools/call needs a tool name" },
          };
        }
        const result = await callTool(params.name, params.arguments ?? {}, ctx);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: result.text }],
            isError: result.isError,
          },
        };
      }
      default:
        if (isNotification) return null;
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `method not found: ${request.method}` },
        };
    }
  } catch (error) {
    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32603,
        message: error instanceof Error ? error.message : String(error),
      },
    };
  }
}

/** Parse one line of stdin. Returns null for blank lines. */
export function parseLine(line: string): JsonRpcRequest | null {
  const trimmed = line.trim();
  if (trimmed.length === 0) return null;
  const parsed = JSON.parse(trimmed) as JsonRpcRequest;
  if (parsed.jsonrpc !== "2.0" || typeof parsed.method !== "string") {
    throw new Error("not a JSON-RPC 2.0 request");
  }
  return parsed;
}
