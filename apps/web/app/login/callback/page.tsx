"use client";

import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams, useRouter } from "next/navigation";
import { useQueryClient } from "@tanstack/react-query";
import { sanitizeNextUrl, useAuthStore } from "@multica/core/auth";
import { useConfigStore } from "@multica/core/config";
import { workspaceKeys } from "@multica/core/workspace/queries";
import { paths, resolvePostAuthDestination } from "@multica/core/paths";
import { api } from "@multica/core/api";
import type { User } from "@multica/core/types";
import { createLogger } from "@multica/core/logger";
import {
  CliAuthorizeCard,
  validateCliCallback,
  redirectToCliCallback,
  peekGoogleOAuthState,
  consumeGoogleOAuthState,
  buildDesktopCallbackUrl,
} from "@multica/views/auth";
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from "@multica/ui/components/ui/card";
import { Button } from "@multica/ui/components/ui/button";
import { useT } from "@multica/views/i18n";
import { Loader2 } from "@multica/ui/icons";
import { CliCallbackError } from "@/features/auth/cli-callback-error";
import { setLoggedInCookie } from "@/features/auth/auth-cookie";
import { callbackErrorFrom, type CallbackError } from "./callback-error";

const authLogger = createLogger("auth.callback");

type HandoffPlatform = "desktop" | "mobile";

interface PendingCliAuth {
  token: string;
  email: string;
  callbackUrl: string;
  cliState: string;
}

interface HandoffState {
  token: string;
  platform: HandoffPlatform;
  nonce?: string;
}

interface ParsedAppState {
  handoffPlatform: HandoffPlatform | null;
  nonce?: string;
  nextUrl: string | null;
  cliCallbackRaw: string | null;
  cliState: string;
}

function parseAppState(appState: string): ParsedAppState {
  const stateParts = appState.split(",");
  const findPart = (prefix: string) =>
    stateParts.find((part) => part.startsWith(prefix));
  const decodePart = (prefix: string): string | null => {
    const part = findPart(prefix);
    if (!part) return null;
    try {
      return decodeURIComponent(part.slice(prefix.length));
    } catch {
      return null;
    }
  };

  const nextRaw = decodePart("next:");
  const cliCallbackRaw = decodePart("cli_callback:");
  const cliState = decodePart("cli_state:") ?? "";
  const nonce = decodePart("nonce:") ?? undefined;
  const handoffPlatform: HandoffPlatform | null = stateParts.includes(
    "platform:mobile",
  )
    ? "mobile"
    : stateParts.includes("platform:desktop")
      ? "desktop"
      : null;

  return {
    handoffPlatform,
    nonce,
    nextUrl: sanitizeNextUrl(nextRaw),
    cliCallbackRaw,
    cliState,
  };
}

function CallbackContent() {
  const { t } = useT("auth");
  const router = useRouter();
  const searchParams = useSearchParams();
  const qc = useQueryClient();
  const loginWithGoogle = useAuthStore((s) => s.loginWithGoogle);
  const loginWithOIDC = useAuthStore((s) => s.loginWithOIDC);
  const allowPrivateCliCallback = useConfigStore(
    (s) => s.allowPrivateCliCallback,
  );
  const configStatus = useConfigStore((s) => s.configStatus);
  const [error, setError] = useState<CallbackError | null>(null);
  const [handoff, setHandoff] = useState<HandoffState | null>(null);
  const [pendingCliAuth, setPendingCliAuth] = useState<PendingCliAuth | null>(
    null,
  );
  const [cliAuthorizing, setCliAuthorizing] = useState(false);
  // Single-use OAuth codes must only be exchanged once even if React StrictMode
  // re-invokes mount effects in development.
  const exchangedCodeRef = useRef<string | null>(null);

  useEffect(() => {
    const errorParam = searchParams.get("error");
    if (errorParam) {
      authLogger.warn("OAuth provider returned an error parameter", errorParam);
      setError(
        errorParam === "access_denied"
          ? { kind: "access_denied" }
          : { kind: "login_failed" },
      );
      return;
    }

    const code = searchParams.get("code");
    if (!code) {
      setError({ kind: "missing_code" });
      return;
    }

    if (exchangedCodeRef.current === code) {
      return;
    }

    const stateParam = searchParams.get("state");
    const state = stateParam || "";
    const redirectUri = `${window.location.origin}/login/callback`;

    const completeWebLogin = async (
      loggedInUser: User,
      nextUrl: string | null,
    ) => {
      const wsList = await api.listWorkspaces();
      qc.setQueryData(workspaceKeys.list(), wsList);
      const onboarded = loggedInUser.onboarded_at != null;

      if (nextUrl) {
        router.push(nextUrl);
        return;
      }

      if (!onboarded) {
        try {
          const invites = await api.listMyInvitations();
          if (invites.length > 0) {
            qc.setQueryData(workspaceKeys.myInvitations(), invites);
            router.push(paths.invitations());
            return;
          }
        } catch {
          // A failed invitation lookup must not trap the user on the callback page.
        }
      }

      router.push(resolvePostAuthDestination(wsList, onboarded));
    };

    // Generic OIDC round-trip: the server verifies the signed state and returns
    // the app state the login page attached (platform, next, CLI callback).
    if (state.startsWith("oidc.")) {
      exchangedCodeRef.current = code;
      loginWithOIDC(code, state)
        .then(({ user, token, appState }) => {
          const destination = parseAppState(appState);
          const cliCallback =
            destination.cliCallbackRaw &&
            validateCliCallback(destination.cliCallbackRaw, {
              allowPrivateIps: allowPrivateCliCallback,
            })
              ? destination.cliCallbackRaw
              : null;

          // A cli_callback that fails validation must not silently fall back
          // to the web flow: the CLI is waiting on a redirect that will never
          // come.
          if (destination.cliCallbackRaw && cliCallback === null) {
            setError({ kind: "invalid_cli_callback" });
            return;
          }

          if (cliCallback) {
            redirectToCliCallback(cliCallback, token, destination.cliState);
            return;
          }

          if (destination.handoffPlatform) {
            const nonce =
              destination.handoffPlatform === "desktop"
                ? destination.nonce
                : undefined;
            setHandoff({ token, platform: destination.handoffPlatform, nonce });
            window.location.href = buildDesktopCallbackUrl(token, nonce);
            return;
          }

          return completeWebLogin(user, destination.nextUrl);
        })
        .catch((err) => {
          authLogger.error("OIDC callback failed", err);
          setError(callbackErrorFrom(err));
        });
      return;
    }

    const peeked = peekGoogleOAuthState(stateParam);
    if (!peeked) {
      exchangedCodeRef.current = code;
      authLogger.warn(
        "Google OAuth callback rejected due to missing or mismatched state",
      );
      setError({ kind: "invalid_state" });
      return;
    }

    if (
      peeked.cliCallback &&
      !validateCliCallback(peeked.cliCallback, {
        allowPrivateIps: allowPrivateCliCallback,
      }) &&
      (configStatus === "idle" || configStatus === "loading") &&
      validateCliCallback(peeked.cliCallback, { allowPrivateIps: true })
    ) {
      return;
    }

    exchangedCodeRef.current = code;

    const oauthState = consumeGoogleOAuthState(stateParam);
    if (!oauthState) {
      authLogger.warn("Google OAuth callback state could not be consumed");
      setError({ kind: "invalid_state" });
      return;
    }

    const platform = oauthState.platform ?? null;
    const desktopNonce = oauthState.desktopNonce;
    const nextUrl = sanitizeNextUrl(oauthState.next ?? null);
    const cliCallback = oauthState.cliCallback ?? null;
    const cliState = oauthState.cliState ?? "";

    if (
      cliCallback !== null &&
      !validateCliCallback(cliCallback, {
        allowPrivateIps: allowPrivateCliCallback,
      })
    ) {
      setError({ kind: "invalid_cli_callback" });
      return;
    }

    if (cliCallback) {
      // CLI login flow: exchange the Google code for a JWT, then require
      // explicit user confirmation showing the callback host before redirecting.
      api
        .googleLogin(code, redirectUri)
        .then(({ token, user }) => {
          setPendingCliAuth({
            token,
            email: user?.email ?? "",
            callbackUrl: cliCallback,
            cliState,
          });
        })
        .catch((err) => {
          authLogger.error("CLI Google OAuth callback failed", err);
          setError(callbackErrorFrom(err));
        });
    } else if (platform) {
      // Native app flow: exchange code for token, then redirect via deep link.
      api
        .googleLogin(code, redirectUri)
        .then(({ token }) => {
          const nonce = platform === "desktop" ? desktopNonce : undefined;
          setHandoff({ token, platform, nonce });
          window.location.href = buildDesktopCallbackUrl(token, nonce);
        })
        .catch((err) => {
          authLogger.error("Native app Google OAuth callback failed", err);
          setError(callbackErrorFrom(err));
        });
    } else {
      // Normal web flow
      loginWithGoogle(code, redirectUri)
        .then((loggedInUser) => completeWebLogin(loggedInUser, nextUrl))
        .catch((err) => {
          authLogger.error("Web Google OAuth callback failed", err);
          setError(callbackErrorFrom(err));
        });
    }
  }, [
    searchParams,
    loginWithGoogle,
    loginWithOIDC,
    router,
    qc,
    allowPrivateCliCallback,
    configStatus,
  ]);

  const errorDescription = (() => {
    if (!error) return null;
    switch (error.kind) {
      case "invalid_cli_callback":
        return null;
      case "invalid_state":
        return t(($) => $.web.callback.invalid_state);
      case "raw":
        return error.text;
      case "missing_code":
        return t(($) => $.web.callback.missing_code);
      case "access_denied":
        return t(($) => $.web.callback.access_denied);
      case "login_failed":
        return t(($) => $.web.callback.login_failed);
      case "account_disabled":
        return t(($) => $.web.callback.account_disabled);
      case "signup_prohibited":
        return t(($) => $.web.callback.signup_prohibited);
      case "email_not_allowed":
        return t(($) => $.web.callback.email_not_allowed);
      case "google_account_no_email":
        return t(($) => $.web.callback.google_account_no_email);
      case "oauth_code_invalid":
        return t(($) => $.web.callback.oauth_code_invalid);
    }
  })();

  if (pendingCliAuth) {
    return (
      <CliAuthorizeCard
        email={pendingCliAuth.email}
        callbackUrl={pendingCliAuth.callbackUrl}
        loading={cliAuthorizing}
        onAuthorize={() => {
          setCliAuthorizing(true);
          setLoggedInCookie();
          redirectToCliCallback(
            pendingCliAuth.callbackUrl,
            pendingCliAuth.token,
            pendingCliAuth.cliState,
          );
        }}
        secondaryLabel={t(($) => $.cli.cancel)}
        onSecondaryAction={() => {
          router.push(paths.login());
        }}
      />
    );
  }

  if (handoff) {
    // Mobile and desktop both land here after the provider round-trip, so the
    // copy follows the platform the deep link is about to open.
    const isMobileHandoff = handoff.platform === "mobile";
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Card className="w-full max-w-sm">
          <CardHeader className="text-center">
            <CardTitle className="text-display-sm">
              {t(($) =>
                isMobileHandoff
                  ? $.web.mobile_handoff.opening_title
                  : $.web.desktop_handoff.opening_title,
              )}
            </CardTitle>
            <CardDescription>
              {t(($) =>
                isMobileHandoff
                  ? $.web.mobile_handoff.opening_description
                  : $.web.desktop_handoff.opening_description,
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex justify-center">
            <Button
              variant="outline"
              onClick={() => {
                window.location.href = buildDesktopCallbackUrl(
                  handoff.token,
                  handoff.nonce,
                );
              }}
            >
              {t(($) =>
                isMobileHandoff
                  ? $.web.mobile_handoff.open_button
                  : $.web.desktop_handoff.open_button,
              )}
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (error?.kind === "invalid_cli_callback") return <CliCallbackError />;

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Card className="w-full max-w-sm">
          <CardHeader className="text-center">
            <CardTitle className="text-display-sm">
              {t(($) => $.web.callback.failed_title)}
            </CardTitle>
            <CardDescription>
              {errorDescription}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex justify-center">
            <a href={paths.login()} className="text-primary underline-offset-4 hover:underline">
              {t(($) => $.web.callback.back_to_login)}
            </a>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center">
      <Card className="w-full max-w-sm">
        <CardHeader className="text-center">
          <CardTitle className="text-display-sm">
            {t(($) => $.web.callback.signing_in)}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex justify-center">
          <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
        </CardContent>
      </Card>
    </div>
  );
}

export default function CallbackPage() {
  return (
    <Suspense fallback={null}>
      <CallbackContent />
    </Suspense>
  );
}
