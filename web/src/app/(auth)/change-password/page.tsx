"use client";

import { useEffect, useState } from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { signOut } from "@/lib/api-fetch";
import { auth, clearSession } from "@/lib/auth";

export default function ChangePasswordPage() {
  const [ready, setReady] = useState(false);
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!auth.getToken()) {
      auth.clearToken();
      window.location.replace("/login");
      return;
    }
    setReady(true);
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!oldPassword || !newPassword) {
      setError(t("Fill in the current password and the new password"));
      return;
    }
    if (newPassword.length < 12) {
      setError(t("Password must be at least 12 characters"));
      return;
    }
    if (newPassword !== confirmPassword) {
      setError(t("The two new passwords do not match"));
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await api.changePassword(oldPassword, newPassword);
      toast.success(t("Password changed. Please sign in again."));
      try {
        sessionStorage.setItem("artex_password_changed", "1");
      } catch {
        // Ignore storage restrictions; the redirect still proceeds.
      }
      clearSession();
      window.location.replace("/login");
    } catch (err) {
      // 403 (e.g. wrong current password) throws ForbiddenError without clearing
      // the session; show the server message directly.
      setError(err instanceof Error ? err.message : t("Request failed"));
    } finally {
      setSubmitting(false);
    }
  }

  if (!ready) return null;

  return (
    <div className="flex h-dvh">
      {/* Left panel */}
      <div className="hidden flex-col items-center justify-center bg-primary p-12 text-center lg:flex lg:w-1/3">
        <div className="relative flex items-center justify-center">
          <div className="absolute size-80 rounded-full border border-primary-foreground/10" />
          <div className="absolute size-60 rounded-full border border-primary-foreground/15" />
          <div className="absolute size-40 rounded-full border border-primary-foreground/20" />
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <picture className="contents">
            <source srcSet="/logo.webp" type="image/webp" />
            <img src="/logo.png" alt="ARTEX" width={160} height={160} className="relative brightness-0 invert" />
          </picture>
        </div>
      </div>

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-background p-8 lg:w-2/3">
        <div className="w-full max-w-md space-y-10 py-24 lg:py-32">
          <div className="space-y-4 text-center">
            <h2 className="text-2xl font-medium tracking-tight">{t("Change password")}</h2>
            <p className="mx-auto max-w-xl text-muted-foreground">
              {t(
                "You must change your password before continuing to use ARTEX. Choose a new password of at least 12 characters.",
              )}
            </p>
          </div>
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="current-password">{t("Current password")}</Label>
              <Input
                id="current-password"
                type="password"
                value={oldPassword}
                onChange={(e) => setOldPassword(e.target.value)}
                placeholder={t("Enter your password")}
                autoFocus
                autoComplete="current-password"
                disabled={submitting}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-password">{t("New password")}</Label>
              <Input
                id="new-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={t("At least 12 characters")}
                autoComplete="new-password"
                disabled={submitting}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="confirm-password">{t("Confirm new password")}</Label>
              <Input
                id="confirm-password"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder={t("Enter the password again")}
                autoComplete="new-password"
                disabled={submitting}
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <Button
              type="submit"
              className="w-full"
              disabled={submitting || !oldPassword || !newPassword || !confirmPassword}
            >
              {submitting ? t("Changing…") : t("Confirm change")}
            </Button>
            <div className="text-center">
              <button
                type="button"
                onClick={() => void signOut()}
                disabled={submitting}
                className="text-sm text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
              >
                {t("Sign out")}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
