import { useState } from "react";
import { deleteArtifact, uploadArtifact } from "../api";
import { Button, Card, EmptyState, ErrorBox, Field, PageHeader, Pill, formatTime } from "../components";
import { useArtifacts } from "../hooks";

const KINDS = [
  "package",
  "index",
  "transcript",
  "vbmeta",
  "catalog",
  "catalog_key",
  "catalog_signature",
  "recovery_asset",
  "approval_token",
  "approval_key",
  "samsung_bl",
  "samsung_ap",
  "samsung_cp",
  "samsung_csc",
  "samsung_home_csc",
  "samsung_pit",
  "samsung_plan",
  "samsung_approval_token",
  "session",
];

function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function ArtifactsPage() {
  const { artifacts, error: listError, loading, refresh } = useArtifacts();
  const [kind, setKind] = useState("package");
  const [name, setName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function upload() {
    if (!file) {
      setError("Choose a file to upload.");
      return;
    }
    setUploading(true);
    setError(null);
    setNotice(null);
    try {
      const uploaded = await uploadArtifact(kind, name || file.name, file);
      setNotice(`Uploaded ${uploaded.name} as ${uploaded.kind} (${uploaded.id}).`);
      setName("");
      setFile(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  }

  async function remove(id: string) {
    setError(null);
    try {
      await deleteArtifact(id);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Content-addressed workspace"
        title="Artifacts"
        description="Upload packages, hash indexes, transcripts, keys, and Samsung files into the local workspace. Every artifact is stored by SHA-256 and referenced by an opaque ID. Cairn still verifies and safety-gates every input."
        actions={<Button variant="secondary" icon="refresh" loading={loading} onClick={() => void refresh()}>Refresh</Button>}
      />

      <div className="callout callout-warn">
        <strong>Untrusted input.</strong>
        <span>Uploaded files are treated as untrusted. They are hashed, parsed, and safety-gated before any write path uses them.</span>
      </div>

      <Card title="Upload an artifact" subtitle="Streams to disk with a size bound and SHA-256 address" icon="layers">
        <div className="form-grid form-grid-3">
          <Field label="kind" required hint="What the file is used as">
            <select className="input" value={kind} onChange={(event) => setKind(event.target.value)}>
              {KINDS.map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </Field>
          <Field label="name" hint="Defaults to the file name">
            <input
              className="input"
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="factory.zip"
            />
          </Field>
          <Field label="file" required>
            <input
              className="input"
              type="file"
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
          </Field>
        </div>
        <div className="form-actions">
          <Button icon="play" loading={uploading} onClick={() => void upload()}>
            Upload artifact
          </Button>
          {file && (
            <span className="muted">
              {file.name} · {formatBytes(file.size)}
            </span>
          )}
        </div>
      </Card>

      <div className="result-area" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {listError && <ErrorBox message={listError} />}
        {notice && <p className="muted">{notice}</p>}
      </div>

      <Card
        title="Stored artifacts"
        subtitle={`${artifacts.length} artifact${artifacts.length === 1 ? "" : "s"}`}
        icon="catalog"
      >
        {artifacts.length === 0 ? (
          <EmptyState
            icon="layers"
            title="No artifacts yet"
            text="Upload a package, hash index, or transcript above to use it from the browser."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>Size</th>
                  <th>SHA-256</th>
                  <th>Uploaded</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {artifacts.map((artifact) => (
                  <tr key={artifact.id}>
                    <td>
                      <strong>{artifact.name}</strong>
                      <div className="mono muted">{artifact.id}</div>
                    </td>
                    <td>
                      <Pill value={artifact.kind} tone="neutral" dot={false} />
                    </td>
                    <td>{formatBytes(artifact.size)}</td>
                    <td className="mono">{artifact.sha256.slice(0, 16)}…</td>
                    <td>{formatTime(artifact.created_at)}</td>
                    <td>
                      <div className="form-actions">
                        <a className="btn btn-ghost" href={artifact.url} download={artifact.name}>
                          Download
                        </a>
                        <Button variant="ghost" icon="close" onClick={() => void remove(artifact.id)}>
                          Delete
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
