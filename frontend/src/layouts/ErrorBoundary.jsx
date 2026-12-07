import React from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";

export class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: "" };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, message: error?.message || "Unexpected rendering error" };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6 text-slate-100">
          <div className="max-w-md rounded-xl border border-red-500/30 bg-slate-900 p-6 text-center shadow-2xl">
            <AlertTriangle className="mx-auto mb-3 h-10 w-10 text-red-400" />
            <h2 className="text-lg font-semibold">CIPHERON Console Encountered an Error</h2>
            <p className="mt-2 font-mono text-xs text-slate-400">{this.state.message}</p>
            <Button
              className="mt-5"
              onClick={() => {
                this.setState({ hasError: false, message: "" });
                window.location.reload();
              }}
            >
              <RotateCcw className="h-4 w-4" /> Reload Console
            </Button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
