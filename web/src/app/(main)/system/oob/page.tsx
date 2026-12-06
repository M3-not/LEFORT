"use client";

import * as React from "react";
import { AlertTriangleIcon, RadioTowerIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { OOBConfig, OOBHit, OOBRegistration } from "@/lib/types";

const POLL_MS = 5000;

// decodeBody renders a captured body: printable payloads as text, binary as a
// base64 notice. The capture endpoint never executes or follows a body.
function decodeBody(b64?: string): string {
  if (!b64) return "";
  try {
    const bin = atob(b64);
    for (let i = 0; i < bin.length; i++) {
      const c = bin.charCodeAt(i);
      if (c < 9 || (c > 13 && c < 32)) return `[base64] ${b64}`;
    }
    return bin;
  } catch {
    return b64;
  }
}

export default function OOBPage() {
  const [cfg, setCfg] = React.useState<OOBConfig | null>(null);
  const [hits, setHits] = React.useState<OOBHit[]>([]);
  const [regs, setRegs] = React.useState<OOBRegistration[]>([]);
  const [err, setErr] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [expanded, setExpanded] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      const [c, h, r] = await Promise.all([api.oobConfig(), api.oobHits(), api.oobRegistrations()]);
      setCfg(c);
      setHits(h);
      setRegs(r);
      setErr("");
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(load, POLL_MS);
  }, [load]);

  const removeToken = async (token: string) => {
    try {
      const res = await api.oobDeleteHits(token);
      toast.success(t("Deleted {n} captured request(s).", { n: res.deleted }));
      await load();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  };

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <RadioTowerIcon className="h-5 w-5 shrink-0" />
          <div>
            <h1 className="text-lg font-semibold leading-tight">{t("Out-of-band evidence")}</h1>
            <p className="mt-0.5 text-sm text-muted-foreground">
              {t("Callbacks received by the OOB receiver for JWT jku/x5u, gRPC and deserialization checks.")}
            </p>
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()}>
          <RefreshCwIcon className="h-4 w-4" /> {t("Refresh")}
        </Button>
      </div>

      {err && <p className="text-sm text-red-500">{t("Failed to load OOB state: {error}", { error: err })}</p>}

      {cfg && !cfg.configured && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-300">
          <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            {t(
              "MARVIA_OOB_BASE_URL is not set. OOB-dependent tests are blocked until an externally reachable callback URL is configured; the receiver never auto-detects a container-local address.",
            )}
          </span>
        </div>
      )}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription>{t("Base URL")}</CardDescription>
            <CardTitle className="truncate text-sm font-medium">{cfg?.base_url || t("not configured")}</CardTitle>
          </CardHeader>
        </Card>
        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription>{t("Listen address")}</CardDescription>
            <CardTitle className="text-sm font-medium">{cfg?.listen_addr || "—"}</CardTitle>
          </CardHeader>
        </Card>
        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription>{t("Token TTL")}</CardDescription>
            <CardTitle className="text-sm font-medium">
              {cfg ? `${Math.round(cfg.token_ttl_seconds / 3600)}h` : "—"}
            </CardTitle>
          </CardHeader>
        </Card>
        <Card className="gap-1.5">
          <CardHeader className="pb-0">
            <CardDescription>{t("Retention")}</CardDescription>
            <CardTitle className="text-sm font-medium">
              {cfg ? `${Math.round(cfg.retention_seconds / 86400)}d` : "—"}
            </CardTitle>
          </CardHeader>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Captured callbacks ({n})", { n: hits.length })}</CardTitle>
          <CardDescription>
            {t("Evidence retrieval and deletion require authentication. Bodies are size-limited and never executed.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {loading && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
          {!loading && hits.length === 0 && <p className="text-sm text-muted-foreground">{t("No callbacks captured yet.")}</p>}
          {hits.map((hit) => (
            <div key={hit.id} className="flex flex-col gap-1 rounded-md border px-3 py-2">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Badge variant="outline">{hit.method}</Badge>
                <span className="min-w-0 flex-1 truncate font-mono text-xs">
                  {hit.path}
                  {hit.query ? `?${hit.query}` : ""}
                </span>
                <span className="shrink-0 text-xs text-muted-foreground">{hit.source_ip}</span>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span>{new Date(hit.received_at).toLocaleString()}</span>
                {hit.purpose && <Badge variant="secondary">{hit.purpose}</Badge>}
                {hit.test_id && <span>{t("test {id}", { id: hit.test_id })}</span>}
                {hit.finding_id && <span>{t("finding {id}", { id: hit.finding_id })}</span>}
                <span className="font-mono">cid={hit.correlation_id}</span>
                <div className="ml-auto flex items-center gap-1">
                  <Button variant="ghost" size="sm" onClick={() => setExpanded(expanded === hit.id ? null : hit.id)}>
                    {expanded === hit.id ? t("Hide") : t("Details")}
                  </Button>
                  <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => void removeToken(hit.token)}>
                    <Trash2Icon className="h-3.5 w-3.5 text-red-500" />
                  </Button>
                </div>
              </div>
              {expanded === hit.id && (
                <div className="mt-1 flex flex-col gap-1">
                  {hit.content_type && (
                    <div className="text-xs text-muted-foreground">content-type: {hit.content_type}</div>
                  )}
                  <pre className="max-h-48 overflow-auto rounded bg-muted/40 p-2 text-xs whitespace-pre-wrap break-all">
                    {decodeBody(hit.body) || t("(empty body)")}
                    {hit.body_truncated ? `\n${t("(body truncated at the configured limit)")}` : ""}
                  </pre>
                </div>
              )}
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("Registered callback tokens ({n})", { n: regs.length })}</CardTitle>
          <CardDescription>{t("Each token maps a callback to the scan/test that created it.")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-1.5">
          {regs.length === 0 && <p className="text-sm text-muted-foreground">{t("No tokens registered yet.")}</p>}
          {regs.map((reg) => (
            <div key={reg.token} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs">
              <span className="font-mono">{reg.token.slice(0, 12)}…</span>
              {reg.purpose && <Badge variant="secondary">{reg.purpose}</Badge>}
              {reg.test_id && <span>{t("test {id}", { id: reg.test_id })}</span>}
              <span className="ml-auto text-muted-foreground">
                {t("expires {when}", { when: new Date(reg.expires_at).toLocaleString() })}
              </span>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
