import * as Tabs from "@radix-ui/react-tabs";
import { motion } from "motion/react";
import { useId, type ReactNode } from "react";
import { cn } from "@/lib/utils";

interface Option<T extends string> {
  value: T;
  label: ReactNode;
}

/** Control segmentat (Radix Tabs), cu indicator animat. */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  size = "md",
  className,
}: {
  value: T;
  onChange: (v: T) => void;
  options: Option<T>[];
  size?: "sm" | "md";
  className?: string;
}) {
  const id = useId();
  return (
    <Tabs.Root value={value} onValueChange={(v) => onChange(v as T)} activationMode="manual">
      <Tabs.List className={cn("relative inline-flex items-center gap-0.5 rounded-lg border border-line-strong bg-surface-3 p-0.5", className)}>
        {options.map((o) => (
          <Tabs.Trigger
            key={o.value}
            value={o.value}
            className={cn(
              "relative z-0 rounded-md font-semibold text-fg-subtle transition-colors duration-150 hover:text-fg data-[state=active]:text-fg",
              size === "sm" ? "h-6 px-2 text-xs" : "h-7 px-3 text-[13px]",
            )}
          >
            {value === o.value && (
              <motion.span
                layoutId={`seg-${id}`}
                className="absolute inset-0 -z-10 rounded-md border border-line-strong bg-surface shadow-sm"
                transition={{ type: "spring", stiffness: 500, damping: 40 }}
              />
            )}
            {o.label}
          </Tabs.Trigger>
        ))}
      </Tabs.List>
    </Tabs.Root>
  );
}
