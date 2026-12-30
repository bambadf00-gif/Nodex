import type { ReactNode } from "react";

type PageHeaderProps = {
  title: string;
  sidebarExpanded?: boolean;
  actions?: ReactNode;
};

export function PageHeader({
  title,
  sidebarExpanded,
  actions,
}: PageHeaderProps) {
  const sidebarClass =
    sidebarExpanded === undefined
      ? ""
      : sidebarExpanded
        ? "page-header--sidebar-expanded"
        : "page-header--sidebar-collapsed";

  return (
    <header className={`page-header ${sidebarClass}`}>
      <h1 className="page-header__title">{title}</h1>
      {actions ? <div className="page-header__actions">{actions}</div> : null}
    </header>
  );
}
