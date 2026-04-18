import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import DropZone from "./components/DropZone";
import SafetyLock from "./components/SafetyLock";
import PassProgress from "./components/PassProgress";
import FileRow from "./components/FileRow";

type Progress = {
  file: string;
  pass: number;
  total_passes: number;
  pass_label: string;
  bytes_done: number;
  bytes_total: number;
};

type FileResult = { file: string; ok: boolean; error: string | null };

export default function App() {
  const [queue, setQueue] = useState<string[]>([]);
  const [unlocked, setUnlocked] = useState(false);
  const [ssdTrim, setSsdTrim] = useState(false);
  const [scrubMeta, setScrubMeta] = useState(true);
  const [progress, setProgress] = useState<Record<string, Progress>>({});
  const [results, setResults] = useState<Record<string, FileResult>>({});
  const [running, setRunning] = useState(false);
  const [sessionId, setSessionId] = useState<string | null>(null);

  useEffect(() => {
    invoke<string>("init_session")
      .then(setSessionId)
      .catch(() => setSessionId("offline"));

    const un = listen<Progress>("shred://progress", (e) => {
      setProgress((prev) => ({ ...prev, [e.payload.file]: e.payload }));
    });
    return () => {
      un.then((f) => f());
    };
  }, []);

  async function addFiles() {
    const picked = await open({ multiple: true, directory: false });
    if (!picked) return;
    const arr = Array.isArray(picked) ? picked : [picked];
    setQueue((q) => Array.from(new Set([...q, ...arr])));
  }

  async function addFolder() {
    const picked = await open({ multiple: false, directory: true });
    if (!picked) return;
    setQueue((q) => Array.from(new Set([...q, picked as string])));
  }

  function onDrop(paths: string[]) {
    setQueue((q) => Array.from(new Set([...q, ...paths])));
  }

  function removePath(p: string) {
    setQueue((q) => q.filter((x) => x !== p));
    setProgress(({ [p]: _drop, ...rest }) => rest);
    setResults(({ [p]: _drop2, ...rest }) => rest);
  }

  function clearAll() {
    setQueue([]);
    setProgress({});
    setResults({});
  }

  async function shred() {
    if (!unlocked || queue.length === 0 || running) return;
    setRunning(true);
    setProgress({});
    setResults({});
    try {
      const out = await invoke<FileResult[]>("shred_files", {
        req: {
          paths: queue,
          ssd_trim: ssdTrim,
          scrub_metadata: scrubMeta,
        },
      });
      const map: Record<string, FileResult> = {};
      for (const r of out) map[r.file] = r;
      setResults(map);
      setQueue((q) => q.filter((p) => !map[p]?.ok));
    } catch (e) {
      console.error(e);
    } finally {
      setRunning(false);
      setUnlocked(false);
    }
  }

  const overall = useMemo(() => {
    const vals = Object.values(progress);
    if (vals.length === 0) return 0;
    const sum = vals.reduce(
      (acc, v) => acc + ((v.pass - 1) / v.total_passes + v.bytes_done / Math.max(1, v.bytes_total) / v.total_passes),
      0
    );
    return Math.min(1, sum / vals.length);
  }, [progress]);

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <h1>Shredder</h1>
          <p className="sub">
            7-pass overwrite
            {sessionId && sessionId !== "offline" && (
              <span className="sid"> · {sessionId.slice(0, 6)}</span>
            )}
          </p>
        </div>
        <div className="overall">
          {overall > 0 && (
            <>
              <span>{Math.round(overall * 100)}%</span>
              <div className="overall-bar">
                <div className="overall-fill" style={{ width: `${overall * 100}%` }} />
              </div>
            </>
          )}
        </div>
      </header>

      <main className="main">
        <section className="left">
          <DropZone onDrop={onDrop} disabled={running} />
          <div className="row">
            <button className="btn" onClick={addFiles} disabled={running}>
              Add files…
            </button>
            <button className="btn" onClick={addFolder} disabled={running}>
              Add folder…
            </button>
            {queue.length > 0 && (
              <button className="btn ghost" onClick={clearAll} disabled={running}>
                Clear
              </button>
            )}
          </div>

          <div className="options">
            <label className="opt">
              <input
                type="checkbox"
                checked={ssdTrim}
                onChange={(e) => setSsdTrim(e.target.checked)}
                disabled={running}
              />
              <span>Issue TRIM on SSDs</span>
            </label>
            <label className="opt">
              <input
                type="checkbox"
                checked={scrubMeta}
                onChange={(e) => setScrubMeta(e.target.checked)}
                disabled={running}
              />
              <span>Scrub filename &amp; timestamps</span>
            </label>
          </div>

          <SafetyLock
            unlocked={unlocked}
            onChange={setUnlocked}
            disabled={running || queue.length === 0}
          />

          <button
            className={`btn primary shred ${!unlocked || queue.length === 0 || running ? "disabled" : ""}`}
            onClick={shred}
            disabled={!unlocked || queue.length === 0 || running}
          >
            {running
              ? "Working…"
              : queue.length === 0
              ? "Shred"
              : queue.length === 1
              ? "Shred 1 item"
              : `Shred ${queue.length} items`}
          </button>
        </section>

        <section className="right">
          <h2>Queue</h2>
          {queue.length === 0 && Object.keys(results).length === 0 && (
            <div className="empty">Nothing queued yet.</div>
          )}
          <ul className="filelist">
            {queue.map((p) => (
              <FileRow
                key={p}
                path={p}
                progress={progress[p]}
                result={results[p]}
                onRemove={() => removePath(p)}
                disabled={running}
              />
            ))}
            {Object.entries(results)
              .filter(([p]) => !queue.includes(p))
              .map(([p, r]) => (
                <FileRow
                  key={p}
                  path={p}
                  progress={undefined}
                  result={r}
                  onRemove={() => removePath(p)}
                  disabled={running}
                />
              ))}
          </ul>

          <h2 className="mt">Progress</h2>
          <PassProgress progress={progress} />
        </section>
      </main>
    </div>
  );
}
