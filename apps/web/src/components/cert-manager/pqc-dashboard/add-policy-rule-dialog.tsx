// Copyright Seaionl Inc. and CertPing contributors
// SPDX-License-Identifier: Apache-2.0

import React, { useState } from "react";
import { CircleNotchIcon } from "@phosphor-icons/react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useAddCryptoPolicyRule } from "@/hooks/use-crypto-policy";
import type { AlertSeverity } from "@/lib/alerts";
import {
  CHOICE_LABEL,
  RULE_KIND_OPTIONS,
  ruleParams,
  type RuleFormValues,
} from "./crypto-policy-format";

interface AddPolicyRuleDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

const INITIAL: RuleFormValues = {
  family: "RSA",
  minBits: "3072",
  list: "",
  choice: "",
};

const SEVERITIES: readonly AlertSeverity[] = ["WARNING", "CRITICAL", "INFO"];

export function AddPolicyRuleDialog({
  open,
  onOpenChange,
}: AddPolicyRuleDialogProps) {
  const addRule = useAddCryptoPolicyRule();
  const [option, setOption] = useState(RULE_KIND_OPTIONS[0]);
  const [values, setValues] = useState<RuleFormValues>(INITIAL);
  const [severity, setSeverity] = useState<AlertSeverity>("WARNING");
  const [error, setError] = useState<string | null>(null);

  const changeOpen = (next: boolean) => {
    if (!next && addRule.isPending) return;
    if (!next) {
      setOption(RULE_KIND_OPTIONS[0]);
      setValues(INITIAL);
      setSeverity("WARNING");
      setError(null);
    }
    onOpenChange(next);
  };

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    const result = ruleParams(option, values);
    if ("error" in result) {
      setError(result.error);
      return;
    }
    setError(null);
    addRule.mutate(
      { kind: option.kind, params: result.params, severity },
      { onSuccess: () => changeOpen(false) },
    );
  };

  const input = option.input;

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>Add rule</DialogTitle>
          <DialogDescription>
            Every certificate and endpoint is checked against the rule now and
            every hour after. A new violation raises one alert.
          </DialogDescription>
        </DialogHeader>
        <form noValidate onSubmit={submit} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="policy-rule-kind">Rule</Label>
            <Select
              value={option.kind}
              onValueChange={(kind) => {
                setOption(
                  RULE_KIND_OPTIONS.find((o) => o.kind === kind) ??
                    RULE_KIND_OPTIONS[0],
                );
                setValues({ ...values, list: "", choice: "" });
                setError(null);
              }}
            >
              <SelectTrigger id="policy-rule-kind">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {RULE_KIND_OPTIONS.map((o) => (
                  <SelectItem key={o.kind} value={o.kind}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {input.type === "keySize" ? (
            <div className="flex gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="policy-rule-family">Key family</Label>
                <Select
                  value={values.family}
                  onValueChange={(family) =>
                    setValues({ ...values, family: family as "RSA" | "EC" })
                  }
                >
                  <SelectTrigger id="policy-rule-family" className="w-28">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="RSA">RSA</SelectItem>
                    <SelectItem value="EC">EC</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="policy-rule-bits">Minimum bits</Label>
                <Input
                  id="policy-rule-bits"
                  inputMode="numeric"
                  className="w-32"
                  value={values.minBits}
                  onChange={(event) =>
                    setValues({ ...values, minBits: event.target.value })
                  }
                />
              </div>
            </div>
          ) : null}

          {input.type === "list" ? (
            <div className="space-y-1.5">
              <Label htmlFor="policy-rule-values">Values</Label>
              <Input
                id="policy-rule-values"
                value={values.list}
                placeholder={input.placeholder}
                autoComplete="off"
                spellCheck={false}
                aria-describedby="policy-rule-values-help"
                onChange={(event) =>
                  setValues({ ...values, list: event.target.value })
                }
              />
              <p
                id="policy-rule-values-help"
                className="text-xs text-muted-foreground"
              >
                {input.help}
              </p>
            </div>
          ) : null}

          {input.type === "choice" ? (
            <div className="space-y-1.5">
              <Label htmlFor="policy-rule-choice">Requirement</Label>
              <Select
                value={values.choice || input.defaultValue}
                onValueChange={(choice) => setValues({ ...values, choice })}
              >
                <SelectTrigger id="policy-rule-choice" className="w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {input.options.map((value) => (
                    <SelectItem key={value} value={value}>
                      {CHOICE_LABEL[value] ?? value}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : null}

          <div className="space-y-1.5">
            <Label htmlFor="policy-rule-severity">Alert severity</Label>
            <Select
              value={severity}
              onValueChange={(value) => setSeverity(value as AlertSeverity)}
            >
              <SelectTrigger id="policy-rule-severity" className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SEVERITIES.map((value) => (
                  <SelectItem key={value} value={value}>
                    {value.charAt(0) + value.slice(1).toLowerCase()}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {error ? (
            <p role="alert" className="text-sm text-danger-foreground">
              {error}
            </p>
          ) : null}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => changeOpen(false)}
              disabled={addRule.isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={addRule.isPending}>
              {addRule.isPending ? (
                <CircleNotchIcon aria-hidden="true" className="animate-spin" />
              ) : null}
              Add rule
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
