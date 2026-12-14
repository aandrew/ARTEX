"use client";

import * as React from "react";

import { RefreshCwIcon, ServerIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { SandboxNode } from "@/lib/types";

// The Hosts screen is a pure read for every role: it lists the hosts the
// sandbox backend can run task work on (cluster nodes in Kubernetes mode,
// the runner's own host in Docker mode) with no write controls at all.

function nodesError(err: unknown): string {
  const status =
    typeof err === "object" && err !== null && "status" in err ? Number((err as { status: number }).status) : 0;
  if (status === 503) {
    return t("No sandbox runner is configured for this deployment.");
  }
  if (status === 501) {
    return t("This deployment's backend does not expose a host list.");
  }
  if (status === 502) {
    return t("The sandbox runner could not be reached.");
  }
  return err instanceof Error ? err.message : String(err);
}

export default function HostsPage() {
  const [nodes, setNodes] = React.useState<SandboxNode[] | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.sandboxNodes();
      setNodes(data.nodes ?? []);
    } catch (err) {
      setNodes([]);
      setError(nodesError(err));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="flex flex-1 flex-col gap-4 p-4 md:p-6">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-2">
          <ServerIcon className="size-5 text-muted-foreground" />
          <h1 className="text-lg font-semibold leading-none">{t("Hosts")}</h1>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? <Spinner className="size-4" /> : <RefreshCwIcon className="size-4" />}
          {t("Refresh")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Hosts the test fleet can run from")}</CardTitle>
          <CardDescription>
            {t(
              "The hosts the sandbox backend can place task workers on. In Kubernetes mode this is every cluster node; in Docker mode it is the runner's own host. Each host egresses with its own address.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {(() => {
            if (loading && nodes === null) {
              return (
                <div className="flex items-center justify-center py-8">
                  <Spinner className="size-5" />
                </div>
              );
            }
            if (error !== null) {
              return <p className="py-8 text-center text-sm text-muted-foreground">{error}</p>;
            }
            if (nodes === null || nodes.length === 0) {
              return <p className="py-8 text-center text-sm text-muted-foreground">{t("No hosts.")}</p>;
            }
            return (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("Host")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead>{t("Internal IP")}</TableHead>
                    <TableHead>{t("Version")}</TableHead>
                    <TableHead>{t("Taints")}</TableHead>
                    <TableHead>{t("Scheduling")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {nodes?.map((node) => (
                    <TableRow key={node.name}>
                      <TableCell className="font-medium">{node.name}</TableCell>
                      <TableCell>
                        {node.ready ? (
                          <Badge variant="default">{t("Ready")}</Badge>
                        ) : (
                          <Badge variant="destructive">{t("Not ready")}</Badge>
                        )}
                      </TableCell>
                      <TableCell>{node.internal_ip ?? "—"}</TableCell>
                      <TableCell>{node.version ?? "—"}</TableCell>
                      <TableCell>
                        {node.taints && node.taints.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {node.taints.map((ta) => (
                              <Badge key={ta} variant="outline">
                                {ta}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          "—"
                        )}
                      </TableCell>
                      <TableCell>
                        {node.unschedulable ? (
                          <Badge variant="outline">{t("Cordoned")}</Badge>
                        ) : (
                          <Badge variant="secondary">{t("Schedulable")}</Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            );
          })()}
        </CardContent>
      </Card>
    </div>
  );
}
