import { useState, type FormEvent } from "react";

const nodexLogo = new URL("../asssets/nodex-logo.svg", import.meta.url).href;
const assistantLogo = new URL(
  "../asssets/nodex-assistant.svg",
  import.meta.url,
).href;

type AuthLandingProps = {
  accountExists: boolean;
  onLogin: (email: string, password: string) => Promise<boolean>;
  onRegister: (email: string, password: string) => Promise<boolean>;
};

export function AuthLanding({
  accountExists,
  onLogin,
  onRegister,
}: AuthLandingProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    const ok = accountExists
      ? await onLogin(email.trim(), password)
      : await onRegister(email.trim(), password);
    setMessage(
      ok
        ? "Accès autorisé."
        : accountExists
          ? "E-mail ou mot de passe invalide."
          : "Impossible de créer le compte.",
    );
    setBusy(false);
  }

  return (
    <main className="auth-landing" data-theme="dark">
      <section className="auth-card" aria-labelledby="auth-heading">
        <div className="auth-brand">
          <img src={nodexLogo} alt="Nodex" />
          <img src={assistantLogo} alt="Assistant IA Nodex" />
        </div>
        <h1 id="auth-heading">Nodex</h1>
        <div className="auth-role">Administration · Agent IA</div>
        <p>
          {accountExists
            ? "Connectez-vous avec le compte administrateur."
            : "Créez le premier compte administrateur."}
        </p>
        <form onSubmit={(event) => void submit(event)}>
          <label>
            <span>E-mail</span>
            <input
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              autoComplete="email"
              required
            />
          </label>
          <label>
            <span>Mot de passe</span>
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete={accountExists ? "current-password" : "new-password"}
              minLength={8}
              required
            />
          </label>
          <button type="submit" disabled={busy}>
            {busy
              ? "Connexion…"
              : accountExists
                ? "Se connecter"
                : "Créer le compte"}
          </button>
        </form>
        {message ? <p role="status">{message}</p> : null}
      </section>
    </main>
  );
}
