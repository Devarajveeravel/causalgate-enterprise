import { useCallback, useEffect, useRef, useState } from "react";
import { api, apiBase, authHeaders, STATIC_DEMO } from "./api";

export interface ScenarioEvent {
  seq: number;
  event_id: string;
  ts: string;
  phase: string;
  lane: "system" | "baseline" | "protected" | "replay";
  type: string;
  title: string;
  payload: Record<string, any>;
}

export type StreamStatus = "connecting" | "live" | "reconnecting" | "polling" | "ended" | "recorded" | "error";

/**
 * Live execution events over Server-Sent Events, read with fetch() so the session token travels in the
 * Authorization header (never in a URL). Events carry a per-execution sequence number: the hook de-duplicates by
 * seq, resumes after the last seen seq on reconnect (Last-Event-ID semantics) and falls back to polling the
 * /events endpoint if streaming keeps failing. No timers invent progress - every item is a backend event.
 */
export function useExecutionEvents(executionId: string | null, onState?: () => void) {
  const [events, setEvents] = useState<ScenarioEvent[]>([]);
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const [error, setError] = useState<string | null>(null);
  const lastSeq = useRef(0);
  const seen = useRef(new Set<number>());
  const stateCb = useRef(onState);
  stateCb.current = onState;

  const add = useCallback((batch: ScenarioEvent[]) => {
    const fresh = batch.filter((e) => !seen.current.has(e.seq));
    if (!fresh.length) return;
    fresh.forEach((e) => seen.current.add(e.seq));
    lastSeq.current = Math.max(lastSeq.current, ...fresh.map((e) => e.seq));
    setEvents((prev) => [...prev, ...fresh].sort((a, b) => a.seq - b.seq));
    if (fresh.some((e) => ["state", "completed", "error", "cancelled", "approval_required", "approval_resolved", "reset"].includes(e.type))) {
      stateCb.current?.();
    }
  }, []);

  useEffect(() => {
    setEvents([]);
    lastSeq.current = 0;
    seen.current = new Set();
    if (!executionId) return;
    let stopped = false;
    const ctrl = new AbortController();

    const poll = async () => {
      setStatus("polling");
      while (!stopped) {
        try {
          const r = await api<{ events: ScenarioEvent[]; state: string }>(
            `/api/scenario-executions/${executionId}/events?after=${lastSeq.current}`,
          );
          add(r.events);
          if (["COMPLETED", "FAILED", "CANCELLED"].includes(r.state)) {
            setStatus("ended");
            return;
          }
        } catch (e) {
          setError(e instanceof Error ? e.message : String(e));
        }
        await new Promise((res) => setTimeout(res, 1000));
      }
    };

    const stream = async () => {
      let failures = 0;
      while (!stopped) {
        try {
          setStatus(failures ? "reconnecting" : "connecting");
          const res = await fetch(`${apiBase}/api/scenario-executions/${executionId}/stream?after=${lastSeq.current}`, {
            headers: { ...authHeaders(), Accept: "text/event-stream", "Last-Event-ID": String(lastSeq.current) },
            signal: ctrl.signal,
          });
          if (!res.ok || !res.body) throw new Error(`stream HTTP ${res.status}`);
          setStatus("live");
          setError(null);
          failures = 0;
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          let buf = "";
          let ended = false;
          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf("\n\n")) >= 0) {
              const block = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              let ev = "message";
              let data = "";
              for (const line of block.split("\n")) {
                if (line.startsWith("event: ")) ev = line.slice(7);
                else if (line.startsWith("data: ")) data += line.slice(6);
              }
              if (ev === "scenario" && data) add([JSON.parse(data) as ScenarioEvent]);
              if (ev === "end") ended = true;
            }
          }
          if (ended) {
            setStatus("ended");
            stateCb.current?.();
            return;
          }
          failures += 1;
        } catch (e) {
          if (stopped || (e instanceof DOMException && e.name === "AbortError")) return;
          failures += 1;
          setError(e instanceof Error ? e.message : String(e));
        }
        if (failures >= 4) return poll();
        setStatus("reconnecting");
        await new Promise((res) => setTimeout(res, Math.min(4000, 400 * 2 ** failures)));
      }
    };

    if (STATIC_DEMO) {
      api<{ events: ScenarioEvent[] }>(`/api/scenario-executions/${executionId}/events`)
        .then((r) => {
          add(r.events);
          setStatus("recorded");
        })
        .catch((e) => {
          setStatus("error");
          setError(e instanceof Error ? e.message : String(e));
        });
    } else {
      void stream();
    }
    return () => {
      stopped = true;
      ctrl.abort();
    };
  }, [executionId, add]);

  return { events, status, error };
}
