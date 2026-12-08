"use client";

import * as React from "react";

import { ActivityIcon, RefreshCwIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { Activity, TaskBudget, TaskOutcome } from "@/lib/types";

const POLL_MS = 5000;
const MAX_ITEMS = 400;

type Category = "planner" | "worker" | "tools" | "errors" | "llm";

function categoryOf(a: Activity): Category | null {
  if (a.is_error) return "errors";
  switch (a.kind) {
    case "round":
    case "intent":
      return "planner";
    case "tool_use":
    case "tool_result":
      return "tools";
    case "llm_switch":
    case "llm_failover":
      return "llm";
    case "text":
    case "thinking":
    case "user":
    case "result":
      return "worker";
    default:
      return null;
  }
}

function kindLabel(a: Activity): string {
  switch (a.kind) {
    case "round":
      return t("Planner round");
    case "intent":
      return t("Intent");
    case "tool_use":
      return t("Tool call");
    case "tool_result":
      return t("Tool result");
    case "llm_switch":
    case "llm_failover":
      return t("LLM switch");
    case "result":
      return t("Result");
    case "user":
      return t("Operator");
    case "text":
      return t("Message");
    case "thinking":
      return t("Thinking");
    default:
      return a.kind;
  }
}

function fmtTime(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString();
}

function fmtDuration(seconds: number): string {
  if (!seconds || seconds <= 0) return "0s";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function BudgetBar({ used, limit, unlimited }: { used: number; limit: number; unlimited: boolean }) {
  const pct = unlimited || limit <= 0 ? 0 : Math.min(100, Math.round((used / limit) * 100));
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
      <div
        className={pct >= 90 ? "h-full bg-destructive" : pct >= 70 ? "h-full bg-amber-500" : "h-full bg-emerald-500"}
        style={{ width: unlimited ? "4%" : `${pct}%` }}
      />
    </div>
  );
}

export function TimelineTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<Activity[]>([]);
  const [budget, setBudget] = React.useState<TaskBudget | null>(null);
  const [outcome, setOutcome] = React.useState<TaskOutcome | null>(null);
  const [filter, setFilter] = React.useState<"all" | Category>("all");
  const [auto, setAuto] = React.useState(true);
  const [loading, setLoading] = React.useState(true);
  const [err, setErr] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [act, bud, out] = await Promise.allSettled([
        api.activity(taskId, { limit: MAX_ITEMS }),
        api.taskBudget(taskId),
        api.taskOutcome(taskId),
      ]);
      if (act.status === "fulfilled") {
        setItems(act.value.items);
        setErr("");
      } else {
        setErr((act.reason as Error)?.message ?? String(act.reason));
      }
      setBudget(bud.status === "fulfilled" ? bud.value : null);
      setOutcome(out.status === "fulfilled" ? out.value : null);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    if (!auto) return;
    return setVisibleInterval(load, POLL_MS);
  }, [load, auto]);

  const filtered = React.useMemo(() => {
    const list = filter === "all" ? items : items.filter((a) => categoryOf(a) === filter);
    return [...list].sort((a, b) => b.seq - a.seq);
  }, [items, filter]);

  const filters: { id: "all" | Category; label: string }[] = [
    { id: "all", label: t("All") },
    { id: "planner", label: t("Planner") },
    { id: "worker", label: t("Worker") },
    { id: "tools", label: t("Tools") },
    { id: "errors", label: t("Errors") },
    { id: "llm", label: t("LLM") },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold">
            <ActivityIcon className="size-5" /> {t("Mission Control")}
          </h2>
          <p className="text-sm text-muted-foreground">
            {t("Unified live timeline of planner rounds, worker activity, tools, findings and budget.")}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            <Switch checked={auto} onCheckedChange={setAuto} /> {t("Auto-refresh")}
          </label>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon /> {t("Refresh")}
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">{t("Budget")}</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4 sm:grid-cols-3">
          <div className="flex flex-col gap-1">
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>{t("Tokens used")}</span>
              <span>
                {budget?.tokens_used ?? 0} / {budget?.tokens_unlimited ? t("Unlimited") : (budget?.tokens_limit ?? 0)}
              </span>
            </div>
            <BudgetBar
              used={budget?.tokens_used ?? 0}
              limit={budget?.tokens_limit ?? 0}
              unlimited={budget?.tokens_unlimited ?? true}
            />
          </div>
          <div className="flex flex-col gap-1">
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>{t("Requests used")}</span>
              <span>
                {budget?.requests_used ?? 0} /{" "}
                {budget?.requests_unlimited ? t("Unlimited") : (budget?.requests_limit ?? 0)}
              </span>
            </div>
            <BudgetBar
              used={budget?.requests_used ?? 0}
              limit={budget?.requests_limit ?? 0}
              unlimited={budget?.requests_unlimited ?? true}
            />
          </div>
          <div className="flex flex-col gap-1 text-xs text-muted-foreground">
            <div className="flex justify-between">
              <span>{t("Wall time")}</span>
              <span className="font-medium text-foreground">{fmtDuration(outcome?.wall_seconds ?? 0)}</span>
            </div>
            <div className="flex justify-between">
              <span>{t("Findings")}</span>
              <span className="font-medium text-foreground">
                {outcome?.findings.total ?? 0} ({outcome?.findings.confirmed ?? 0} {t("Confirmed")})
              </span>
            </div>
            <div className="flex justify-between">
              <span>{t("Tool calls")}</span>
              <span className="font-medium text-foreground">{outcome?.tool_calls ?? 0}</span>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="flex flex-wrap gap-2">
        {filters.map((f) => (
          <Button
            key={f.id}
            size="sm"
            variant={filter === f.id ? "default" : "outline"}
            onClick={() => setFilter(f.id)}
          >
            {f.label}
          </Button>
        ))}
      </div>

      {err ? <p className="text-sm text-destructive">{err}</p> : null}

      <Card>
        <CardContent className="max-h-[60vh] overflow-auto p-0">
          {filtered.length === 0 ? (
            <p className="p-6 text-center text-sm text-muted-foreground">{t("No activity yet")}</p>
          ) : (
            <ul className="divide-y">
              {filtered.map((a) => (
                <li
                  key={a.seq}
                  className={`flex flex-wrap items-center gap-2 px-4 py-2 text-sm ${a.is_error ? "bg-destructive/5" : ""}`}
                >
                  <span className="w-20 shrink-0 font-mono text-xs text-muted-foreground">{fmtTime(a.ts)}</span>
                  <Badge variant="outline" className="shrink-0">
                    {kindLabel(a)}
                  </Badge>
                  {a.worker ? (
                    <span className="shrink-0 text-xs text-muted-foreground">{a.worker}</span>
                  ) : null}
                  <span className={`min-w-0 flex-1 truncate ${a.is_error ? "text-destructive" : ""}`}>
                    {a.summary}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
