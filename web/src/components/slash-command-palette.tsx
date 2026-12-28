"use client";

import * as React from "react";

import { CrosshairIcon, RadarIcon, ScaleIcon, ShieldCheckIcon } from "lucide-react";

import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { t } from "@/i18n";
import {
  SLASH_COMMAND_CATEGORIES,
  type SlashCommand,
  type SlashCommandCategory,
  slashCommandSearch,
} from "@/lib/slash-commands";
import { cn } from "@/lib/utils";

// Category labels are translated here rather than in the registry itself, which
// stays dependency-free so its unit tests run under plain `node --test`.
const CATEGORY_LABELS: Record<SlashCommandCategory, string> = {
  recon: t("Reconnaissance"),
  hunt: t("Hunting"),
  validation: t("Validation"),
  governance: t("Governance & control"),
};

const CATEGORY_ICONS: Record<SlashCommandCategory, React.ComponentType<{ className?: string }>> = {
  recon: RadarIcon,
  hunt: CrosshairIcon,
  validation: ShieldCheckIcon,
  governance: ScaleIcon,
};

// SlashCommandPalette is the composer-anchored "/" command list (PR12). It owns no
// state: the parent (Composer) derives the open state from the composer value,
// drives ArrowUp/ArrowDown/Enter/Tab/Escape while the palette is open, and keeps
// focus inside the textarea the whole time — the same contract as the @mention
// popover of MentionTextarea, so the two never fight over the keyboard.
export function SlashCommandPalette({
  anchor,
  open,
  onOpenChange,
  query,
  selectedIndex,
  onSelect,
  onSelectedIndexChange,
}: {
  anchor: React.ReactNode;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  query: string;
  selectedIndex: number;
  onSelect: (command: SlashCommand) => void;
  onSelectedIndexChange: (index: number) => void;
}) {
  const items = React.useMemo(() => slashCommandSearch(query), [query]);
  const listId = React.useId();
  const count = items.length;
  const active = count ? Math.min(selectedIndex, count - 1) : 0;

  React.useEffect(() => {
    if (open) document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: "nearest" });
  }, [active, listId, open]);

  // Group the filtered commands by category in registry order so the palette reads
  // like the blueprint's phase grouping; index is the global selection index
  // across groups (ArrowUp/Down walk the flattened list).
  const rows = React.useMemo(() => {
    const out: { command: SlashCommand; index: number }[] = [];
    for (const category of SLASH_COMMAND_CATEGORIES) {
      for (const command of items) {
        if (command.category === category) out.push({ command, index: out.length });
      }
    }
    return out;
  }, [items]);

  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverAnchor asChild>
        <div data-slash-anchor className="flex min-w-0 flex-1 self-stretch">
          {anchor}
        </div>
      </PopoverAnchor>
      <PopoverContent
        side="top"
        align="start"
        className="w-[min(30rem,calc(100vw-2rem))] gap-1 p-1.5"
        onOpenAutoFocus={(event) => event.preventDefault()}
        onCloseAutoFocus={(event) => event.preventDefault()}
        onInteractOutside={(event) => {
          // Clicks inside the composer (the textarea itself) and on the palette's
          // quick-action toggle are not dismissals; the mention popover of the same
          // textarea applies the same rule for its own content.
          if (event.target instanceof Element && event.target.closest("[data-slash-anchor],[data-slash-toggle]")) {
            event.preventDefault();
          }
        }}
        aria-label={t("Rhodawk operator commands")}
      >
        <div className="flex items-center justify-between px-2 py-1 text-muted-foreground text-xs">
          <span>{t("Rhodawk operator commands")}</span>
          <span>{t("↑↓ Select · Enter Insert · Esc Close")}</span>
        </div>
        <div id={listId} role="listbox" aria-label={t("Slash commands")} className="max-h-64 overflow-y-auto">
          {rows.length === 0 && (
            <div role="status" className="p-3 text-muted-foreground text-sm">
              {t("No matching command")}
            </div>
          )}
          {SLASH_COMMAND_CATEGORIES.map((category) => {
            const group = rows.filter((row) => row.command.category === category);
            if (group.length === 0) return null;
            const Icon = CATEGORY_ICONS[category];
            return (
              <div key={category} className="py-0.5">
                <div className="flex items-center gap-1.5 px-2 py-1 text-muted-foreground text-[11px] font-medium">
                  <Icon className="size-3" />
                  {CATEGORY_LABELS[category]}
                </div>
                {group.map(({ command, index }) => (
                  <button
                    key={command.name}
                    id={`${listId}-${index}`}
                    type="button"
                    role="option"
                    aria-selected={active === index}
                    className={cn(
                      "flex w-full flex-col gap-0.5 rounded-md px-2 py-2 text-start hover:bg-accent",
                      active === index && "bg-accent",
                    )}
                    onMouseDown={(event) => event.preventDefault()}
                    onMouseEnter={() => onSelectedIndexChange(index)}
                    onClick={() => onSelect(command)}
                  >
                    <span className="flex w-full items-center gap-2">
                      <span className="font-mono text-sm font-medium">/{command.name}</span>
                      {command.args && (
                        <span className="truncate font-mono text-muted-foreground text-xs">{command.args}</span>
                      )}
                      <span className="ms-auto shrink-0 rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                        {CATEGORY_LABELS[category]}
                      </span>
                    </span>
                    <span className="w-full truncate text-muted-foreground text-xs">{t(command.description)}</span>
                  </button>
                ))}
              </div>
            );
          })}
        </div>
      </PopoverContent>
    </Popover>
  );
}
