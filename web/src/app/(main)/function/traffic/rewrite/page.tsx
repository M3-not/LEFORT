"use client";

import * as React from "react";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CopyIcon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  RewriteAction,
  RewriteHeaderMatcher,
  RewriteMatchers,
  RewriteRule,
  RewriteRuleInput,
  RewriteTestResult,
} from "@/lib/types";

const ACTION_TYPES = [
  "set_method",
  "set_path_query",
  "replace_url",
  "set_header",
  "replace_header",
  "delete_header",
  "set_body",
  "replace_body",
  "inject",
  "set_status",
  "redirect",
  "drop",
  "delay",
];

function emptyAction(): RewriteAction {
  return { type: "set_header", name: "X-Marvia-Test", value: "1" };
}

function emptyForm(): RewriteRuleInput {
  return {
    name: "",
    enabled: false,
    phase: "request",
    priority: 0,
    matchers: {},
    actions: [emptyAction()],
    note: "",
  };
}

function formFromRule(rule: RewriteRule): RewriteRuleInput {
  return {
    name: rule.name,
    enabled: rule.enabled,
    phase: rule.phase,
    priority: rule.priority,
    matchers: rule.matchers ?? {},
    actions: (rule.actions ?? []).map((a) => ({ ...a })),
    note: rule.note ?? "",
  };
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</Label>
      {children}
    </div>
  );
}

function splitList(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function HeaderMatcherEditor({
  label,
  value,
  onChange,
}: {
  label: string;
  value: RewriteHeaderMatcher | undefined;
  onChange: (next: RewriteHeaderMatcher | undefined) => void;
}) {
  return (
    <div className="grid grid-cols-2 gap-2">
      <Field label={label}>
        <Input
          value={value?.name ?? ""}
          placeholder="Content-Type"
          onChange={(e) => {
            const name = e.target.value;
            onChange(name ? { name, value_regex: value?.value_regex } : undefined);
          }}
        />
      </Field>
      <Field label={t("Value regex")}>
        <Input
          value={value?.value_regex ?? ""}
          placeholder="application/json"
          onChange={(e) => onChange(value ? { ...value, value_regex: e.target.value } : undefined)}
          disabled={!value?.name}
        />
      </Field>
    </div>
  );
}

export default function RewriteRulesPage() {
  const [rules, setRules] = React.useState<RewriteRule[]>([]);
  const [form, setForm] = React.useState<RewriteRuleInput>(emptyForm);
  const [editingID, setEditingID] = React.useState<number | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [preview, setPreview] = React.useState<RewriteTestResult | null>(null);
  const [sample, setSample] = React.useState({
    method: "GET",
    url: "https://example.com/api/users?id=1",
    requestHeaders: "{}",
    requestBody: "",
    status: "200",
    responseHeaders: '{"Content-Type":["application/json"]}',
    responseBody: '{"ok":true}',
  });

  const load = React.useCallback(async () => {
    try {
      const resp = await api.rewriteRules();
      setRules(resp);
    } catch (e) {
      toast.error(t("Load failed: {error}", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const selectRule = (rule: RewriteRule) => {
    setEditingID(rule.id);
    setForm(formFromRule(rule));
    setPreview(null);
  };

  const newRule = () => {
    setEditingID(null);
    setForm(emptyForm());
    setPreview(null);
  };

  const patchMatchers = (patch: Partial<RewriteMatchers>) => {
    setForm((f) => ({ ...f, matchers: { ...f.matchers, ...patch } }));
  };

  const patchAction = (index: number, patch: Partial<RewriteAction>) => {
    setForm((f) => ({
      ...f,
      actions: f.actions.map((a, i) => (i === index ? { ...a, ...patch } : a)),
    }));
  };

  const save = async () => {
    setBusy(true);
    try {
      const saved = editingID == null ? await api.createRewriteRule(form) : await api.updateRewriteRule(editingID, form);
      toast.success(t("Rewrite rule saved"));
      setEditingID(saved.id);
      setForm(formFromRule(saved));
      await load();
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const toggle = async (rule: RewriteRule, enabled: boolean) => {
    try {
      await api.toggleRewriteRule(rule.id, enabled);
      await load();
    } catch (e) {
      toast.error(t("Toggle failed: {error}", { error: (e as Error).message }));
    }
  };

  const remove = async (rule: RewriteRule) => {
    if (!window.confirm(t("Delete rule {name}?", { name: rule.name }))) return;
    try {
      await api.deleteRewriteRule(rule.id);
      if (editingID === rule.id) newRule();
      await load();
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
    }
  };

  const duplicate = async (rule: RewriteRule) => {
    try {
      await api.duplicateRewriteRule(rule.id);
      await load();
    } catch (e) {
      toast.error(t("Duplicate failed: {error}", { error: (e as Error).message }));
    }
  };

  const move = async (index: number, delta: number) => {
    const next = [...rules];
    const target = index + delta;
    if (target < 0 || target >= next.length) return;
    [next[index], next[target]] = [next[target], next[index]];
    setRules(next);
    try {
      await api.reorderRewriteRules(next.map((r) => r.id));
      await load();
    } catch (e) {
      toast.error(t("Reorder failed: {error}", { error: (e as Error).message }));
      await load();
    }
  };

  const parseHeaders = (raw: string): Record<string, string[]> => {
    try {
      const parsed = JSON.parse(raw || "{}");
      return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, string[]>) : {};
    } catch {
      return {};
    }
  };

  const runPreview = async () => {
    setBusy(true);
    try {
      const result = await api.testRewriteRule({
        rule: form,
        request: {
          method: sample.method,
          url: sample.url,
          headers: parseHeaders(sample.requestHeaders),
          body: sample.requestBody,
        },
        response: {
          status: Number(sample.status) || 200,
          headers: parseHeaders(sample.responseHeaders),
          body: sample.responseBody,
        },
      });
      setPreview(result);
    } catch (e) {
      toast.error(t("Preview failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const headerMatcher = form.matchers.headers?.[0];
  const respHeaderMatcher = form.matchers.resp_headers?.[0];

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <RefreshCwIcon className="h-5 w-5 shrink-0" />
          <div>
            <h1 className="text-lg font-semibold leading-tight">{t("Rewrite rules")}</h1>
            <p className="mt-0.5 text-sm text-muted-foreground">
              {t("Rewrite requests and responses through the MITM proxy on port 8788. Rules apply immediately after save.")}
            </p>
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={newRule}>
          <PlusIcon className="h-4 w-4" /> {t("New rule")}
        </Button>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("Rules")}</CardTitle>
            <CardDescription>{t("Priority ascending: the last rule runs last.")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {loading && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}
            {!loading && rules.length === 0 && <p className="text-sm text-muted-foreground">{t("No rewrite rules yet.")}</p>}
            {rules.map((rule, index) => (
              <div
                key={rule.id}
                className={`flex items-center gap-2 rounded-lg border px-3 py-2 ${
                  editingID === rule.id ? "border-primary/60 bg-primary/5" : "bg-muted/20"
                }`}
              >
                <Switch checked={rule.enabled} onCheckedChange={(v) => void toggle(rule, v)} />
                <button className="min-w-0 flex-1 text-left" onClick={() => selectRule(rule)}>
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium">{rule.name}</span>
                    <Badge variant="outline">{rule.phase}</Badge>
                    {rule.load_error && <Badge variant="destructive">{t("load error")}</Badge>}
                  </div>
                  <div className="truncate text-xs text-muted-foreground">
                    {t("priority {n}", { n: rule.priority })} · {rule.actions.length} {t("actions")}
                  </div>
                </button>
                <div className="flex shrink-0 items-center gap-0.5">
                  <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => void move(index, -1)}>
                    <ArrowUpIcon className="h-3.5 w-3.5" />
                  </Button>
                  <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => void move(index, 1)}>
                    <ArrowDownIcon className="h-3.5 w-3.5" />
                  </Button>
                  <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => void duplicate(rule)}>
                    <CopyIcon className="h-3.5 w-3.5" />
                  </Button>
                  <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => void remove(rule)}>
                    <Trash2Icon className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <PencilIcon className="h-4 w-4" /> {editingID == null ? t("New rule") : t("Edit rule #{id}", { id: editingID })}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="grid grid-cols-2 gap-3">
              <Field label={t("Name")}>
                <Input value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} />
              </Field>
              <Field label={t("Phase")}>
                <NativeSelect
                  value={form.phase}
                  onChange={(e) => setForm((f) => ({ ...f, phase: e.target.value as "request" | "response" }))}
                >
                  <NativeSelectOption value="request">{t("Request")}</NativeSelectOption>
                  <NativeSelectOption value="response">{t("Response")}</NativeSelectOption>
                </NativeSelect>
              </Field>
              <Field label={t("Priority")}>
                <Input
                  type="number"
                  value={form.priority}
                  onChange={(e) => setForm((f) => ({ ...f, priority: Number(e.target.value) || 0 }))}
                />
              </Field>
              <Field label={t("Note")}>
                <Input value={form.note} onChange={(e) => setForm((f) => ({ ...f, note: e.target.value }))} />
              </Field>
            </div>

            <Separator />
            <div className="text-sm font-medium">{t("Matchers")}</div>
            <div className="grid grid-cols-2 gap-3">
              <Field label={t("Methods")}>
                <Input
                  placeholder="GET, POST"
                  value={(form.matchers.methods ?? []).join(", ")}
                  onChange={(e) => patchMatchers({ methods: splitList(e.target.value) })}
                />
              </Field>
              <Field label={t("Host")}>
                <Input
                  placeholder="api.example.com or *.example.com"
                  value={form.matchers.host ?? ""}
                  onChange={(e) => patchMatchers({ host: e.target.value })}
                />
              </Field>
              <Field label={t("Path regex")}>
                <Input
                  placeholder="^/api/users"
                  value={form.matchers.url_regex ?? ""}
                  onChange={(e) => patchMatchers({ url_regex: e.target.value })}
                />
              </Field>
              <Field label={t("Body regex")}>
                <Input
                  value={form.matchers.body_regex ?? ""}
                  onChange={(e) => patchMatchers({ body_regex: e.target.value })}
                />
              </Field>
            </div>
            <HeaderMatcherEditor
              label={t("Request header")}
              value={headerMatcher}
              onChange={(next) => patchMatchers({ headers: next ? [next] : [] })}
            />
            <div className="grid grid-cols-2 gap-3">
              <Field label={t("Response status")}>
                <Input
                  placeholder="200, 4xx"
                  value={(form.matchers.status ?? []).join(", ")}
                  onChange={(e) => patchMatchers({ status: splitList(e.target.value) })}
                />
              </Field>
              <Field label={t("Response body regex")}>
                <Input
                  value={form.matchers.resp_body_regex ?? ""}
                  onChange={(e) => patchMatchers({ resp_body_regex: e.target.value })}
                />
              </Field>
            </div>
            <HeaderMatcherEditor
              label={t("Response header")}
              value={respHeaderMatcher}
              onChange={(next) => patchMatchers({ resp_headers: next ? [next] : [] })}
            />

            <Separator />
            <div className="flex items-center justify-between">
              <div className="text-sm font-medium">{t("Actions")}</div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setForm((f) => ({ ...f, actions: [...f.actions, emptyAction()] }))}
              >
                <PlusIcon className="h-3.5 w-3.5" /> {t("Add action")}
              </Button>
            </div>
            <div className="flex flex-col gap-2">
              {form.actions.map((action, index) => (
                <div key={index} className="grid grid-cols-[1fr_1fr_1fr_1fr_auto] items-end gap-2 rounded-lg border p-2">
                  <Field label={t("Type")}>
                    <NativeSelect value={action.type} onChange={(e) => patchAction(index, { type: e.target.value })}>
                      {ACTION_TYPES.map((type) => (
                        <NativeSelectOption key={type} value={type}>
                          {type}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                  </Field>
                  <Field label={t("Header name")}>
                    <Input value={action.name ?? ""} onChange={(e) => patchAction(index, { name: e.target.value })} />
                  </Field>
                  <Field label={t("Regex")}>
                    <Input value={action.regex ?? ""} onChange={(e) => patchAction(index, { regex: e.target.value })} />
                  </Field>
                  <Field label={t("Value")}>
                    <Input value={action.value ?? ""} onChange={(e) => patchAction(index, { value: e.target.value })} />
                  </Field>
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => setForm((f) => ({ ...f, actions: f.actions.filter((_, i) => i !== index) }))}
                  >
                    <Trash2Icon className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>

            <div className="flex items-center justify-between pt-1">
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={form.enabled} onCheckedChange={(v) => setForm((f) => ({ ...f, enabled: v }))} />
                {t("Enabled")}
              </label>
              <Button onClick={() => void save()} disabled={busy}>
                {busy ? t("Saving…") : t("Save rule")}
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <PlayIcon className="h-4 w-4" /> {t("Test this rule")}
          </CardTitle>
          <CardDescription>
            {t("Runs the editor's rule against a sample exchange. It never touches the live proxy or the database.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-3 md:grid-cols-3">
            <Field label={t("Method")}>
              <Input value={sample.method} onChange={(e) => setSample((s) => ({ ...s, method: e.target.value }))} />
            </Field>
            <Field label={t("URL")}>
              <Input value={sample.url} onChange={(e) => setSample((s) => ({ ...s, url: e.target.value }))} />
            </Field>
            <Field label={t("Response status")}>
              <Input value={sample.status} onChange={(e) => setSample((s) => ({ ...s, status: e.target.value }))} />
            </Field>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("Request headers (JSON)")}>
              <Textarea
                className="font-mono text-xs"
                rows={3}
                value={sample.requestHeaders}
                onChange={(e) => setSample((s) => ({ ...s, requestHeaders: e.target.value }))}
              />
            </Field>
            <Field label={t("Response headers (JSON)")}>
              <Textarea
                className="font-mono text-xs"
                rows={3}
                value={sample.responseHeaders}
                onChange={(e) => setSample((s) => ({ ...s, responseHeaders: e.target.value }))}
              />
            </Field>
            <Field label={t("Request body")}>
              <Textarea
                className="font-mono text-xs"
                rows={3}
                value={sample.requestBody}
                onChange={(e) => setSample((s) => ({ ...s, requestBody: e.target.value }))}
              />
            </Field>
            <Field label={t("Response body")}>
              <Textarea
                className="font-mono text-xs"
                rows={3}
                value={sample.responseBody}
                onChange={(e) => setSample((s) => ({ ...s, responseBody: e.target.value }))}
              />
            </Field>
          </div>
          <div>
            <Button variant="outline" onClick={() => void runPreview()} disabled={busy}>
              <PlayIcon className="h-4 w-4" /> {t("Run preview")}
            </Button>
          </div>
          {preview && (
            <div className="rounded-lg border bg-muted/20 p-3 text-xs">
              <div className="mb-2 flex gap-2">
                <Badge variant={preview.changed ? "default" : "secondary"}>
                  {preview.changed ? t("changed") : t("unchanged")}
                </Badge>
                {preview.drop && <Badge variant="destructive">{t("dropped")}</Badge>}
              </div>
              <pre className="overflow-auto whitespace-pre-wrap font-mono">{JSON.stringify(preview, null, 2)}</pre>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
