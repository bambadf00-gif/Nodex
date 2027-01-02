import { useEffect, useState } from "react";
import {
  getAuthStatus,
  loginAuth,
  logoutAuth,
  registerAuth,
} from "../src/api";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

type RefreshStatus = (token: string) => Promise<void>;

export function useSession(
  refreshStatus: RefreshStatus,
  onLogout: () => void,
) {
  const [token, setToken] = useState("");
  const [authChecked, setAuthChecked] = useState(false);
  const [accountExists, setAccountExists] = useState(true);

  useEffect(() => {
    void (async () => {
      const { response, body } = await getAuthStatus();
      if (
        response.ok &&
        isRecord(body) &&
        body.authenticated === true
      ) {
        setToken("session");
        await refreshStatus("session");
      } else {
        setToken("");
      }
      if (response.ok && isRecord(body)) {
        setAccountExists(body.account_exists === true);
      }
      setAuthChecked(true);
    })();
  }, [refreshStatus]);

  async function authenticate(
    mode: "login" | "register",
    email: string,
    password: string,
  ): Promise<boolean> {
    const { response } =
      mode === "register"
        ? await registerAuth(email, password)
        : await loginAuth(email, password);
    if (!response.ok) return false;
    setToken("session");
    await refreshStatus("session");
    return true;
  }

  async function logout(): Promise<void> {
    await logoutAuth();
    setToken("");
    onLogout();
  }

  return {
    token,
    authChecked,
    accountExists,
    authenticate,
    logout,
  };
}
