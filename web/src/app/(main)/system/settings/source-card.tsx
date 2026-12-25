"use client";

import { useQuery } from "@tanstack/react-query";
import { BookLockIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { queryKeys } from "@/lib/query/keys";

// SourceDisclosureCard (PR18 / Screen 6): the AGPL §13 source disclosure. Every
// console user can reach the exact source this deployment was built from — the
// public repo, the license and the build commit — straight from System
// Settings. The endpoint is public and static per build, so the card renders
// even before any task exists.
export function SourceDisclosureCard() {
  const sourceQuery = useQuery({
    queryKey: queryKeys.versionSource(),
    queryFn: api.versionSource,
    staleTime: Infinity,
  });
  const source = sourceQuery.data;
  const shortCommit = source?.commit ? source.commit.slice(0, 12) : "";

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <BookLockIcon className="size-4" />
          {t("Source code (AGPL-3.0)")}
        </CardTitle>
        <CardDescription>
          {t(
            "This console is part of an AGPL-3.0 work: section 13 entitles every user of the network service to the corresponding source. The link below serves exactly the build this deployment runs.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {sourceQuery.isPending && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
        {sourceQuery.isError && (
          <p className="text-muted-foreground text-sm">{t("Source disclosure endpoint unavailable.")}</p>
        )}
        {source && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="font-normal">
                {source.license}
              </Badge>
              {shortCommit && <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{shortCommit}</code>}
              {shortCommit && <CopyButton text={source.commit} size="xs" variant="ghost" />}
            </div>
            <a
              href={source.repo}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-primary text-sm hover:underline"
            >
              {source.repo}
            </a>
          </>
        )}
      </CardContent>
    </Card>
  );
}
