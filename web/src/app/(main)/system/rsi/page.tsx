"use client";

import * as React from "react";
import { BrainCircuitIcon, RefreshCwIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { RSILesson, RSIStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const POLL_MS = 8000;

const MODE_META: Record<string, { label: string; tone: string }> = {
  off: { label: t("Off"), tone: "bg-slate-500/15 text-slate-600 dark:text-slate-300" },
  shadow: { label: t("Shadow (measurement only)"), tone: "bg-amber-500/15 text-amber-600 dark:text-amber-400" },
  inject: { label: t("Inject (feeds planning)"), tone: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" },
};

const KIND_META: Record<string, { label: string; tone: string }> = {
  positive: { label: t("Positive"), tone: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" },
  negative: { label: t("Negative"), tone: "bg-rose-500/15 text-rose-600 dark:text-rose-400" },
  caution: { label: t("Caution"), tone: "bg-amber-500/15 text-amber-600 dark:text-amber-400" },
};

const STATUS_META: Record<string, { label: string; tone: string }> = {
  candidate: { label: t("Candidate"), tone: "bg-blue-500/15 text-blue-600 dark:text-blue-400" },
  adopted: { label: t("Adopted"), tone: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" },
  retired: { label: t("Retired"), tone: "bg-slate-500/15 text-slate-600 dark:text-slate-300" },
};

function Stat({ label, value, sub }: { label: string; value: React.ReactNode; sub?: string }) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription>{label}</CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {sub && <CardContent className="text-xs text-muted-foreground">{sub}</CardContent>}
    </Card>
  );
}

function Chip({ meta, fallback }: { meta?: { label: string; tone: string }; fallback: string }) {
  return (
    <span className={cn("shrink-0 rounded px-1.5 py-0.5 text-xs font-medium", meta?.tone ?? "bg-muted text-muted-foreground")}>
      {meta?.label ?? fallback}
    </span>
  );
}

function LessonRow({ lesson }: { lesson: RSILesson }) {
  return (
    <div className="flex flex-col gap-1 rounded-md border px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <Chip meta={KIND_META[lesson.kind]} fallback={lesson.kind} />
        <Chip meta={STATUS_META[lesson.status]} fallback={lesson.status} />
        <span className="text-xs text-muted-foreground">
          {t("{n} evidence", { n: lesson.support })} · {lesson.cue}
        </span>
      </div>
      <p className="text-sm break-words">{lesson.action}</p>
      {lesson.evidence.length > 0 && (
        <p className="truncate text-xs text-muted-foreground">{lesson.evidence.slice(0, 4).join("; ")}</p>
      )}
    </div>
  );
}

export default function RSIPage() {
  const [status, setStatus] = React.useState<RSIStatus | null>(null);
  const [err, setErr] = React.useState("");
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    try {
      setStatus(await api.rsiStatus());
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

  const mode = status?.mode ?? "off";
  const modeMeta = MODE_META[mode] ?? MODE_META.off;
  const stats = status?.stats;

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <BrainCircuitIcon className="h-5 w-5 shrink-0" />
          <div>
            <h1 className="text-lg font-semibold leading-tight">{t("Recursive self-improvement")}</h1>
            <p className="mt-0.5 text-sm text-muted-foreground">
              {t("Evidence-gated lessons extracted from closed tasks, and the gating state they feed.")}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className={cn("rounded px-2 py-1 text-xs font-medium", modeMeta.tone)}>{modeMeta.label}</span>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            <RefreshCwIcon className="h-4 w-4" /> {t("Refresh")}
          </Button>
        </div>
      </div>

      {err && <p className="text-sm text-red-500">{t("Failed to load RSI status: {error}", { error: err })}</p>}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("How this loop behaves")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 text-sm">
          <p className="break-words">{status?.description ?? t("Loading…")}</p>
          <p className="text-muted-foreground">
            {t(
              "Lessons are extracted deterministically from closed-task findings and retests; no model is called to write them. A lesson is admitted only with a cue, an action, and at least one evidence row.",
            )}
          </p>
        </CardContent>
      </Card>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label={t("Total lessons")} value={stats?.total ?? "—"} sub={t("live library")} />
        <Stat
          label={t("Candidates")}
          value={stats?.by_status?.candidate ?? 0}
          sub={t("awaiting adoption")}
        />
        <Stat label={t("Tasks shown lessons")} value={stats?.tasks_with_lessons ?? 0} sub={t("distinct tasks")} />
        <Stat
          label={t("Shadow / inject usage")}
          value={`${stats?.usage_shadow ?? 0} / ${stats?.usage_inject ?? 0}`}
          sub={t("logged selections")}
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("Recent lessons")}</CardTitle>
            <CardDescription>{t("Newest lessons across all scopes and statuses.")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {loading && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
            {!loading && (status?.recent_lessons?.length ?? 0) === 0 && (
              <p className="text-sm text-muted-foreground">
                {t("No lessons yet. They appear after a task closes with confirmed findings or retests.")}
              </p>
            )}
            {status?.recent_lessons?.map((lesson) => <LessonRow key={lesson.id} lesson={lesson} />)}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("Usage history")}</CardTitle>
            <CardDescription>
              {t("Which lessons were selected for which task, and in which mode.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-1.5">
            {loading && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
            {!loading && (status?.recent_usage?.length ?? 0) === 0 && (
              <p className="text-sm text-muted-foreground">{t("No lesson selections logged yet.")}</p>
            )}
            {status?.recent_usage?.map((u, i) => (
              <div key={`${u.lesson_id}-${u.task_id}-${u.mode}-${i}`} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                <Badge variant="outline">{u.mode}</Badge>
                <span className="min-w-0 flex-1 truncate">
                  {u.kind}: {u.cue}
                </span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {t("task {id}", { id: u.task_id })}
                </span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
