import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function Section({
  title,
  aside,
  children,
  className,
}: {
  title: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("px-5 py-4", className)}>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h3 className="label-caps">{title}</h3>
        {aside && <div className="flex items-center gap-2 text-xs text-fg-subtle">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

export function KV({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(0,9.5rem)_1fr] gap-x-4 gap-y-2 text-sm">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-fg-subtle">{k}</dt>
          <dd className="min-w-0 truncate text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Note({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cn("text-[13px] leading-relaxed text-fg-subtle", className)}>{children}</p>;
}
