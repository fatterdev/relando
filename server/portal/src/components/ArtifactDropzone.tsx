import { useRef, useState, type DragEvent } from "react";
import {
  uploadArtifact,
  type ArtifactKind,
  type ArtifactUploadResponse,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatBytes } from "../lib/format";
import type { PortalSettings } from "../lib/settings";
import { CopyIdPill } from "./CopyIdPill";

export type UploadedArtifactInfo = ArtifactUploadResponse & {
  fileName: string;
};

export function ArtifactDropzone({
  settings,
  kind,
  label = "Artifact blob upload",
  hint = "Drag and drop a file or browse — SHA-256 is computed in the browser and verified by the Engine.",
  accept,
  onUploaded,
}: {
  settings: PortalSettings;
  kind: ArtifactKind;
  label?: string;
  hint?: string;
  accept?: string;
  onUploaded: (info: UploadedArtifactInfo) => void;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const { authenticated } = useAuth();
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploaded, setUploaded] = useState<UploadedArtifactInfo | null>(null);

  const handleFile = async (file: File) => {
    if (!authenticated) {
      setError("Sign in before uploading artifacts.");
      return;
    }
    setError(null);
    setUploading(true);
    try {
      const res = await uploadArtifact(settings, file, kind);
      const info: UploadedArtifactInfo = {
        contentHash: res.contentHash,
        storageUri: res.storageUri,
        downloadUri: res.downloadUri,
        size: res.size,
        fileName: file.name,
      };
      setUploaded(info);
      onUploaded(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setUploading(false);
    }
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void handleFile(file);
    }
  };

  return (
    <div className="field">
      <span className="field-label">{label}</span>
      <div
        className={`dropzone${dragging ? " dragging" : ""}${uploading ? " busy" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        onClick={() => {
          if (!uploading) inputRef.current?.click();
        }}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.key === "Enter" || e.key === " ") && !uploading) {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
      >
        <input
          ref={inputRef}
          type="file"
          accept={accept}
          style={{ display: "none" }}
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) void handleFile(file);
            e.target.value = "";
          }}
        />
        {uploading ? (
          <p className="dropzone-title">Hashing & uploading to Engine…</p>
        ) : uploaded ? (
          <div className="dropzone-done" onClick={(e) => e.stopPropagation()}>
            <div>
              <strong>{uploaded.fileName}</strong>{" "}
              <span className="note">({formatBytes(uploaded.size)})</span>
            </div>
            <div style={{ marginTop: 4 }}>
              sha256 <CopyIdPill value={uploaded.contentHash} head={10} tail={6} />
              {" · "}
              <button
                type="button"
                className="btn secondary"
                style={{ padding: "2px 8px", fontSize: 11, marginTop: 0 }}
                onClick={() => inputRef.current?.click()}
              >
                Replace file
              </button>
            </div>
          </div>
        ) : (
          <>
            <p className="dropzone-title">
              Drop file here or <span className="dropzone-link">choose file</span>
            </p>
            <p className="field-hint" style={{ marginTop: 2 }}>
              {hint}
            </p>
          </>
        )}
      </div>
      {error ? (
        <p className="field-error" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}
