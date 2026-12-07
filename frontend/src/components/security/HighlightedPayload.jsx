export function HighlightedPayload({ text, matches }) {
  const spans = (matches || [])
    .filter((m) => m.start !== null && m.end !== null && m.end > m.start)
    .map((m) => ({
      start: m.start,
      end: m.end,
      match: m,
    }))
    .sort((a, b) => a.start - b.start);

  if (spans.length === 0) {
    return (
      <pre className="whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950/90 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
        {text}
      </pre>
    );
  }

  const segments = [];
  let cursor = 0;

  for (let i = 0; i < spans.length; i++) {
    const s = spans[i];
    if (s.start < cursor) continue;
    if (s.start > cursor) {
      segments.push(<span key={`txt-${cursor}`}>{text.slice(cursor, s.start)}</span>);
    }
    const isPii = s.match.category === "pii_leakage";
    const highlightClass = isPii
      ? "border-b-2 border-blue-400 bg-blue-500/20 text-blue-200"
      : "border-b-2 border-red-400 bg-red-500/25 text-red-200";

    segments.push(
      <mark
        key={`span-${i}-${s.start}`}
        title={`${s.match.rule_id}: ${s.match.rule_name}`}
        className={`rounded px-0.5 py-0.5 font-semibold ${highlightClass}`}
      >
        {text.slice(s.start, s.end)}
      </mark>
    );
    cursor = s.end;
  }

  if (cursor < text.length) {
    segments.push(<span key="txt-end">{text.slice(cursor)}</span>);
  }

  return (
    <pre className="whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950/90 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
      {segments}
    </pre>
  );
}
