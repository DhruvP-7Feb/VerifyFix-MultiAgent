import { useState, useEffect, useCallback } from 'react';
import { API_BASE_URL, apiFetch } from '@/lib/api';

const EMPTY_STATE = {
  isScanning: false,
  isLoadingSaved: false,
  scanId: null,
  activeRepo: null,
  activeBranch: null,
  nodeStates: {},
  logs: [],
  metrics: { candidates: 0, pruned: 0, confirmed: 0, retries: 0 },
  findings: [],
  error: null,
  fullFiles: {},
  dependencyFiles: {},
  fileTree: '',
  contextSummary: '',
};

export function useScanStream() {
  const [state, setState] = useState(EMPTY_STATE);

  const resetScan = useCallback(() => {
    setState(EMPTY_STATE);
  }, []);

  const startScan = useCallback(async (repoUrl, branchName, token, isDemo = false) => {
    setState({
      ...EMPTY_STATE,
      isScanning: true,
      activeRepo: isDemo || !repoUrl.trim() ? 'verifyfix-demo/vulnerable-flask-auth' : repoUrl.trim(),
      activeBranch: isDemo || !repoUrl.trim() ? 'main' : branchName || 'main',
    });

    try {
      const response = await apiFetch('/api/scan/start', {
        method: 'POST',
        body: JSON.stringify({ repo_url: repoUrl, branch_name: branchName, token, demo: isDemo, github_token: token }),
      });

      const data = await response.json();
      if (!data.success) {
        throw new Error(data.error || 'Failed to start scan');
      }

      setState((prev) => ({ ...prev, scanId: data.scan_id }));
    } catch (err) {
      setState((prev) => ({
        ...prev,
        isScanning: false,
        error: err instanceof Error ? err.message : String(err),
      }));
    }
  }, []);

  const loadScan = useCallback(async (targetScanId) => {
    setState((prev) => ({ ...prev, isLoadingSaved: true, isScanning: false, error: null }));
    try {
      const res = await apiFetch(`/api/scan/result?scan_id=${encodeURIComponent(targetScanId)}`);
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || 'Unable to load saved scan');
      }

      const candidates = Array.isArray(data.candidate_vulns) ? data.candidate_vulns : [];
      const kept = Array.isArray(data.pruned_vulns) ? data.pruned_vulns : [];
      const remediations = Array.isArray(data.final_remediations) ? data.final_remediations : [];
      const prunedCount = candidates.length > 0 ? Math.max(0, candidates.length - kept.length) : 0;
      const secureCount = Object.values(data.docker_status || {}).filter((v) => v === 'SECURE').length;

      setState({
        isScanning: false,
        isLoadingSaved: false,
        scanId: data.scan_id,
        activeRepo: data.repo || null,
        activeBranch: data.branch || 'main',
        nodeStates: {
          node_github_ingest: 'completed',
          node_discovery: 'completed',
          node_rag: 'completed',
          node_critic: 'completed',
          node_sandbox: 'completed',
          node_retry: data.retry_count > 0 ? 'completed' : 'idle',
          node_remediation: 'completed',
          node_complete: 'completed',
        },
        logs: (Array.isArray(data.logs) ? data.logs : []).map((msg) => ({
          timestamp: data.completed_at || data.started_at || new Date().toISOString(),
          message: msg,
        })),
        metrics: {
          candidates: candidates.length,
          pruned: Math.max(prunedCount, secureCount),
          confirmed: remediations.length,
          retries: Number(data.retry_count || 0),
        },
        findings: remediations,
        error: null,
        fullFiles: data.full_files || {},
        dependencyFiles: data.dependency_files || {},
        fileTree: data.file_tree || '',
        contextSummary: data.analyzed_context_summary || '',
      });
    } catch (err) {
      setState((prev) => ({
        ...prev,
        isLoadingSaved: false,
        error: err instanceof Error ? err.message : 'Failed to load scan',
      }));
    }
  }, []);

  useEffect(() => {
    if (!state.scanId || !state.isScanning) return;

    const eventSource = new EventSource(`${API_BASE_URL}/api/scan/stream?scan_id=${state.scanId}`, {
      withCredentials: true,
    });

    eventSource.addEventListener('pipeline_start', () => {
      setState((prev) => ({ ...prev, isScanning: true }));
    });

    eventSource.addEventListener('node_update', (event) => {
      try {
        const data = JSON.parse(event.data);
        const nodeName = `node_${data.step.toLowerCase()}`;
        let frontendState = 'idle';
        if (data.status === 'running' || data.status === 'looping') frontendState = 'running';
        if (data.status === 'completed') frontendState = 'completed';
        if (data.status === 'error') frontendState = 'error';

        setState((prev) => ({
          ...prev,
          nodeStates: {
            ...prev.nodeStates,
            [nodeName]: frontendState,
          },
          metrics: data.retry_count !== undefined
            ? { ...prev.metrics, retries: data.retry_count }
            : prev.metrics,
        }));
      } catch (err) {
        console.error('Error parsing node_update', err);
      }
    });

    eventSource.addEventListener('log', (event) => {
      try {
        const data = JSON.parse(event.data);
        setState((prev) => ({
          ...prev,
          logs: [...prev.logs, { timestamp: data.timestamp || new Date().toISOString(), message: data.message }],
        }));
      } catch (err) {
        console.error('Error parsing log', err);
      }
    });

    eventSource.addEventListener('state_delta', (event) => {
      try {
        const data = JSON.parse(event.data);
        setState((prev) => {
          const updates = {
            ...prev,
            metrics: { ...prev.metrics },
          };

          if (data.candidate_vulns) updates.metrics.candidates = data.candidate_vulns.length;
          if (data.pruned_vulns_count !== undefined) updates.metrics.pruned = data.pruned_vulns_count;
          if (data.retry_count !== undefined) updates.metrics.retries = data.retry_count;

          if (data.docker_status) {
            const secureCount = Object.values(data.docker_status).filter((v) => v === 'SECURE').length;
            if (secureCount > 0) {
              updates.metrics.pruned = Math.max(updates.metrics.pruned, secureCount);
            }
          }

          if (data.final_remediations) {
            updates.findings = data.final_remediations;
            updates.metrics.confirmed = data.final_remediations.length;
            if (updates.metrics.candidates > 0) {
              updates.metrics.pruned = Math.max(
                updates.metrics.pruned,
                updates.metrics.candidates - data.final_remediations.length
              );
            }
          }

          if (data.summary) {
            if (typeof data.summary.confirmed_vulnerabilities === 'number') {
              updates.metrics.confirmed = data.summary.confirmed_vulnerabilities;
            }
            if (typeof data.summary.secure_findings === 'number') {
              updates.metrics.pruned = Math.max(updates.metrics.pruned, data.summary.secure_findings);
            }
          }

          if (data.full_files !== undefined) updates.fullFiles = data.full_files;
          if (data.dependency_files !== undefined) updates.dependencyFiles = data.dependency_files;
          if (data.file_tree !== undefined) updates.fileTree = data.file_tree;
          if (data.analyzed_context_summary !== undefined) updates.contextSummary = data.analyzed_context_summary;

          return updates;
        });
      } catch (err) {
        console.error('Error parsing state_delta', err);
      }
    });

    eventSource.addEventListener('pipeline_end', () => {
      setState((prev) => ({
        ...prev,
        isScanning: false,
        nodeStates: {
          ...prev.nodeStates,
          node_complete: 'completed',
          node_retry: prev.metrics.retries > 0 ? 'completed' : prev.nodeStates.node_retry || 'idle',
        },
      }));
      eventSource.close();
    });

    eventSource.addEventListener('stream_end', () => {
      setState((prev) => ({ ...prev, isScanning: false }));
      eventSource.close();
    });

    eventSource.addEventListener('error', (e) => {
      if (e && e.data) {
        try {
          const data = JSON.parse(e.data);
          setState((prev) => ({ ...prev, error: data.message, isScanning: false }));
        } catch {
          setState((prev) => ({ ...prev, error: 'Stream connection lost.', isScanning: false }));
        }
      } else {
        setState((prev) => ({ ...prev, error: 'Connection lost to scan stream.', isScanning: false }));
      }
      eventSource.close();
    });

    return () => {
      eventSource.close();
    };
  }, [state.scanId, state.isScanning]);

  return {
    ...state,
    startScan,
    loadScan,
    resetScan,
  };
}
