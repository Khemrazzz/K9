import Link from "next/link";

const links = [
  { key: "overview", label: "Overview", path: "" },
  { key: "findings", label: "Findings", path: "/findings" },
  { key: "imports", label: "Scan imports", path: "/imports" },
] as const;

export type OrganizationSection = (typeof links)[number]["key"];

export function OrganizationNav({
  organizationId,
  active,
}: {
  organizationId: string;
  active: OrganizationSection;
}) {
  return (
    <nav className="tabs" aria-label="Organization sections">
      {links.map((link) => (
        <Link
          key={link.key}
          href={`/app/org/${organizationId}${link.path}`}
          aria-current={link.key === active ? "page" : undefined}
        >
          {link.label}
        </Link>
      ))}
    </nav>
  );
}
