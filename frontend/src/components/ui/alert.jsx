import * as React from "react";
import { cva } from "class-variance-authority";
import { cn } from "@/services/utils";

const alertVariants = cva(
  "relative flex w-full items-start gap-3 rounded-lg border p-3.5 text-sm",
  {
    variants: {
      variant: {
        default: "border-slate-800 bg-slate-900/70 text-slate-200",
        destructive: "border-red-500/40 bg-red-950/35 text-red-200",
        warning: "border-amber-500/40 bg-amber-950/35 text-amber-200",
        success: "border-emerald-500/40 bg-emerald-950/35 text-emerald-200",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

const Alert = React.forwardRef(({ className, variant, ...props }, ref) => (
  <div ref={ref} role="alert" className={cn(alertVariants({ variant }), className)} {...props} />
));
Alert.displayName = "Alert";

const AlertTitle = React.forwardRef(({ className, ...props }, ref) => (
  <h5 ref={ref} className={cn("font-semibold leading-none tracking-tight", className)} {...props} />
));
AlertTitle.displayName = "AlertTitle";

const AlertDescription = React.forwardRef(({ className, ...props }, ref) => (
  <div ref={ref} className={cn("mt-1 text-xs opacity-90", className)} {...props} />
));
AlertDescription.displayName = "AlertDescription";

export { Alert, AlertTitle, AlertDescription };
