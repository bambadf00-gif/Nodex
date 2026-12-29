type PageHeaderProps = {
  title: string;
  sidebarExpanded?: boolean;
};

export function PageHeader({ title, sidebarExpanded }: PageHeaderProps) {
  const sidebarClass =
    sidebarExpanded === undefined
      ? ""
      : sidebarExpanded
        ? "page-header--sidebar-expanded"
        : "page-header--sidebar-collapsed";

  return (
    <header className={`page-header ${sidebarClass}`}>
      <h1 className="page-header__title">{title}</h1>
    </header>
  );
}
