import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-md text-[13px] font-semibold transition-colors duration-150 disabled:pointer-events-none disabled:opacity-40 [&_svg]:size-[15px] [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-fg text-canvas hover:bg-fg-muted",
        secondary: "border border-line-strong bg-surface text-fg hover:bg-surface-3",
        ghost: "text-fg-muted hover:bg-fg/[0.06] hover:text-fg",
        outline: "border border-line-strong text-fg-muted hover:border-fg/40 hover:text-fg",
        danger: "border border-quarantined/50 bg-quarantined/5 text-quarantined hover:bg-quarantined/10",
        go: "bg-trusted text-canvas hover:bg-trusted/90",
      },
      size: {
        default: "h-8 px-3",
        sm: "h-7 px-2.5 text-xs",
        icon: "size-8",
        "icon-sm": "size-7",
      },
    },
    defaultVariants: { variant: "ghost", size: "default" },
  },
);

export function Button({
  className,
  variant,
  size,
  asChild = false,
  ...props
}: ComponentProps<"button"> & VariantProps<typeof buttonVariants> & { asChild?: boolean }) {
  const Comp = asChild ? Slot : "button";
  return <Comp data-slot="button" className={cn(buttonVariants({ variant, size, className }))} {...props} />;
}
