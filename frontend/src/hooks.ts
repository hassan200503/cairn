import { useCallback, useEffect, useState } from "react";
import { fetchPolicy, listArtifacts } from "./api";
import type { Artifact, PolicyInfo } from "./types";

export function useArtifacts() {
  const [artifacts, setArtifacts] = useState<Artifact[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const payload = await listArtifacts();
      setArtifacts(payload.artifacts ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Artifacts unavailable");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { artifacts, error, loading, refresh };
}

export function usePolicy() {
  const [policy, setPolicy] = useState<PolicyInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      setPolicy(await fetchPolicy());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy unavailable");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { policy, error, refresh };
}
