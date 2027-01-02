import { useEffect, useState } from "react";

export type Theme = "dark" | "light";

function systemTheme(): Theme {
  return window.matchMedia("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const savedTheme = window.localStorage.getItem("nodex_theme");
      if (savedTheme === "light" || savedTheme === "dark") {
        return savedTheme;
      }
      return systemTheme();
    } catch {
      return systemTheme();
    }
  });

  useEffect(() => {
    try {
      window.localStorage.setItem("nodex_theme", theme);
    } catch {
      return;
    }
  }, [theme]);

  function toggleTheme() {
    setTheme((current) => (current === "dark" ? "light" : "dark"));
  }

  return { theme, setTheme, toggleTheme };
}
