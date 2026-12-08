"use client";

import * as React from "react";

import Link from "next/link";

import { HeartPulseIcon, RefreshCwIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { HealthDetailed } from "@/lib/types";

const POLL_MS = 8000;

type HealthState = "healthy" | "degraded" | "unconfigured";

function stateBadge(state: HealthState) {
  const label = t(state === "healthy" ? "healthy" : state === "degraded" ? "degraded" : "unconfigured");
  const cls =
    state === "healthy"
      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
      : state === "degraded"
        ? "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400"
        : "border-muted-foreground/30 bg-muted text-muted-foreground";
  return (
    <Badge variant="outline" className={cls}>
      {label}
    </Badge>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 py-1 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className="font-medium">{value}</span>
    </div>
  );
}

function formatBytes(n?: number) {
  if (!n || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export default function HealthPage() {
  const [data, setData] = React.useState<HealthDetailed | null>(null);
  const [err, setErr] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [auto, setAuto] = React.useState(true);

  const load = React.useCallback(async () => {
    try {
      setData(await api.healthDetailed());
      setErr("");
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    if (!auto) return;
    return setVisibleInterval(load, POLL_MS);
  }, [load, auto]);

  const dbState: HealthState = data?.database.connected ? "healthy" : "degraded";
  const proxyState: HealthState = data?.proxy.running ? "healthy" : "degraded";
  const oobState: HealthState = data?.oob.configured ? "healthy" : "unconfigured";
  const llmState: HealthState = (data?.llm_pool.provider_count ?? 0) > 0 ? "healthy" : "unconfigured";

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold">
            <HeartPulseIcon className="size-6" /> {t("System health")}
          </h1>
          <p className="text-sm text-muted-foreground">
            {t("Live status of the database, proxy, OOB receiver, LLM pool and runtime.")}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            <Switch checked={auto} onCheckedChange={setAuto} /> {t("Auto-refresh")}
          </label>
          <Button variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon /> {t("Refresh")}
          </Button>
        </div>
      </div>

      {err ? (
        <Card>
          <CardContent className="pt-6 text-sm text-destructive">
            {t("Failed to load health status")}: {err}
          </CardContent>
        </Card>
      ) : null}

      {data ? (
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>{t("Database")}</CardTitle>
                <CardDescription>{data.database.mode}</CardDescription>
              </div>
              {stateBadge(dbState)}
            </CardHeader>
            <CardContent>
              <Row label={t("Connected")} value={data.database.connected ? t("yes") : t("no")} />
              {data.database.ping_ms !== undefined ? (
                <Row label={t("Ping latency")} value={`${data.database.ping_ms.toFixed(1)} ms`} />
              ) : null}
              {data.database.migrations_applied !== undefined ? (
                <Row
                  label={t("Migrations")}
                  value={`${data.database.migrations_applied} (${data.database.latest_migration ?? 0})`}
                />
              ) : null}
              {data.database.error ? <p className="mt-2 text-xs text-destructive">{data.database.error}</p> : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>{t("MITM proxy")}</CardTitle>
                <CardDescription>{data.proxy.listen_addr ?? "—"}</CardDescription>
              </div>
              {stateBadge(proxyState)}
            </CardHeader>
            <CardContent>
              <Row label={t("Running")} value={data.proxy.running ? t("yes") : t("no")} />
              <Row label={t("Index size")} value={formatBytes(data.proxy.index_size_bytes)} />
              <Row label={t("Exchanges")} value={data.proxy.exchanges ?? 0} />
              {data.proxy.error ? <p className="mt-2 text-xs text-muted-foreground">{data.proxy.error}</p> : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>{t("OOB receiver")}</CardTitle>
                <CardDescription>{data.oob.listen_addr ?? "—"}</CardDescription>
              </div>
              {stateBadge(oobState)}
            </CardHeader>
            <CardContent>
              <Row label={t("Configured")} value={data.oob.configured ? t("yes") : t("no")} />
              <Row label={t("Fail-closed")} value={data.oob.fail_closed ? t("yes") : t("no")} />
              <Row label={t("Registrations")} value={data.oob.registrations ?? 0} />
              <Row label={t("Hits")} value={data.oob.hits ?? 0} />
              {!data.oob.configured ? (
                <Button asChild variant="link" className="mt-2 px-0">
                  <Link href="/system/oob">{t("Configure OOB")}</Link>
                </Button>
              ) : null}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>{t("LLM pool")}</CardTitle>
                <CardDescription>{data.llm_pool.default_profile || "—"}</CardDescription>
              </div>
              {stateBadge(llmState)}
            </CardHeader>
            <CardContent>
              <Row label={t("Providers")} value={data.llm_pool.provider_count ?? 0} />
              {llmState === "unconfigured" ? (
                <Button asChild variant="link" className="mt-2 px-0">
                  <Link href="/system/llm">{t("Configure LLM")}</Link>
                </Button>
              ) : null}
            </CardContent>
          </Card>

          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle>{t("Runtime")}</CardTitle>
              <CardDescription>
                {t("Last checked")}: {new Date(data.checked_at).toLocaleTimeString()}
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-x-8 gap-y-1 sm:grid-cols-2">
              <Row label={t("Version")} value={data.runtime.version} />
              <Row label={t("Go version")} value={data.runtime.go_version} />
              <Row label={t("Uptime")} value={`${data.runtime.uptime_seconds}s`} />
              <Row label={t("Workers")} value={data.runtime.workers} />
              <Row label={t("Active tasks")} value={data.runtime.active_tasks} />
              <Row label={t("Queued tasks")} value={data.runtime.queued_tasks} />
              <Row label={t("RSI mode")} value={data.runtime.rsi_mode} />
            </CardContent>
          </Card>
        </div>
      ) : null}
    </div>
  );
}
