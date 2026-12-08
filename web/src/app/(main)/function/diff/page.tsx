"use client";

import * as React from "react";

import { GitCompareArrowsIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { RunDiff, Task } from "@/lib/types";

const CLASSES = ["new", "fixed", "unchanged", "regressed"] as const;

function classLabel(c: string) {
  switch (c) {
    case "new":
      return t("New");
    case "fixed":
      return t("Fixed");
    case "regressed":
      return t("Regressed");
    default:
      return t("Persistent");
  }
}

function classClass(c: string) {
  switch (c) {
    case "new":
      return "border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-400";
    case "fixed":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
    case "regressed":
      return "border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400";
    default:
      return "border-muted-foreground/30 bg-muted text-muted-foreground";
  }
}

export default function DiffPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [base, setBase] = React.useState("");
  const [compare, setCompare] = React.useState("");
  const [diff, setDiff] = React.useState<RunDiff | null>(null);
  const [err, setErr] = React.useState("");
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => setTasks(r.tasks))
      .catch((e) => setErr((e as Error).message));
  }, []);

  async function run() {
    if (!base || !compare || base === compare) {
      setErr(t("Select two different runs"));
      return;
    }
    setLoading(true);
    setErr("");
    try {
      setDiff(await api.tasksDiff(base, compare));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div>
        <h1 className="flex items-center gap-2 text-2xl font-semibold">
          <GitCompareArrowsIcon className="size-6" /> {t("Run Diff")}
        </h1>
        <p className="text-sm text-muted-foreground">
          {t("Compare two runs and classify findings as new, fixed, persistent or regressed.")}
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Compare two runs")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-4">
          <label className="flex flex-col gap-1 text-sm">
            <span className="text-muted-foreground">{t("Baseline")}</span>
            <select
              className="h-9 rounded-md border bg-background px-3 text-sm"
              value={base}
              onChange={(e) => setBase(e.target.value)}
            >
              <option value="">—</option>
              {tasks.map((task) => (
                <option key={task.id} value={task.id}>
                  {task.name || task.description || task.id}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            <span className="text-muted-foreground">{t("Compare")}</span>
            <select
              className="h-9 rounded-md border bg-background px-3 text-sm"
              value={compare}
              onChange={(e) => setCompare(e.target.value)}
            >
              <option value="">—</option>
              {tasks.map((task) => (
                <option key={task.id} value={task.id}>
                  {task.name || task.description || task.id}
                </option>
              ))}
            </select>
          </label>
          <Button onClick={() => void run()} disabled={loading}>
            {t("Run comparison")}
          </Button>
        </CardContent>
      </Card>

      {err ? <p className="text-sm text-destructive">{err}</p> : null}

      {diff ? (
        <>
          <div className="flex flex-wrap gap-2">
            {CLASSES.map((c) => (
              <Badge key={c} variant="outline" className={classClass(c)}>
                {classLabel(c)}:{" "}
                {c === "unchanged" ? diff.summary.unchanged : (diff.summary[c as "new" | "fixed" | "regressed"] ?? 0)}
              </Badge>
            ))}
          </div>
          <Card>
            <CardHeader>
              <CardTitle>{t("Findings")}</CardTitle>
              <CardDescription>
                {diff.baseline} → {diff.current}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {diff.results.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("No differences")}</p>
              ) : (
                <div className="flex flex-col divide-y">
                  {diff.results.map((r, i) => (
                    <div key={`${r.fingerprint}-${i}`} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                      <Badge variant="outline" className={classClass(r.class)}>
                        {classLabel(r.class)}
                      </Badge>
                      <span className="font-medium">{r.finding.Name || r.finding.VulnClass || "—"}</span>
                      <span className="text-muted-foreground">
                        {r.finding.Host}
                        {r.finding.Path ? r.finding.Path : ""}
                      </span>
                      <span className="ml-auto uppercase text-xs text-muted-foreground">{r.finding.Severity}</span>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </>
      ) : null}
    </div>
  );
}
