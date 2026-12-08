"use client";

import * as React from "react";

import { FlaskConicalIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// DemoSeedCard loads or clears the safe, local-only demo engagement. It never
// contacts a target: the backend seeds PostgreSQL and local stores only.
export function DemoSeedCard({ prominent = false }: { prominent?: boolean }) {
  const [busy, setBusy] = React.useState(false);

  async function seed() {
    setBusy(true);
    try {
      const r = await api.demoSeed();
      toast.success(r.already ? t("Demo engagement already loaded") : t("Demo engagement loaded"));
    } catch (e) {
      toast.error(`${t("Failed to load demo engagement")}: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function clear() {
    setBusy(true);
    try {
      await api.demoClear();
      toast.success(t("Demo data cleared"));
    } catch (e) {
      toast.error(`${t("Failed to clear demo data")}: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className={prominent ? "border-dashed" : undefined}>
      <CardContent className="flex flex-wrap items-center gap-3 py-4">
        <FlaskConicalIcon className="size-5 text-muted-foreground" />
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium">{t("Evaluation demo")}</p>
          <p className="text-xs text-muted-foreground">
            {t("Seed a safe, local-only demo engagement to explore every feature without a live target.")}
          </p>
        </div>
        <Button onClick={() => void seed()} disabled={busy}>
          <FlaskConicalIcon /> {t("Load Demo Engagement")}
        </Button>
        <Button variant="outline" onClick={() => void clear()} disabled={busy}>
          <Trash2Icon /> {t("Clear Demo Data")}
        </Button>
      </CardContent>
    </Card>
  );
}
