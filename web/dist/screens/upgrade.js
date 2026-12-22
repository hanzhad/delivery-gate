import { Icon } from "../icons.js";
import { Button, EmptyState, Skeleton } from "../kit.js";
import { bumpBadgeTone, semverBump } from "../semver.js";
import { U } from "../app.js";

let upgradeCache = null;

export function renderUpgrade({ ctx, header, main }) {
  let l = !upgradeCache, s = false, d = upgradeCache, err = "", loadSeq = 0;

  const refresh = () => {
    upgradeCache = null;
    d = null;
    load(true);
  };

  const bumpBadge = (bump) => {
    if (!bump || bump === "none") return null;
    const tone = bumpBadgeTone(bump);
    const label = bump.charAt(0).toUpperCase() + bump.slice(1);
    return U.el("span", { className: `dg-badge dg-bump-badge dg-bump--${bump} dg-badge--${tone}` }, label);
  };

  const draw = () => {
    const up = d?.upgrade || {};
    const hasUpgrade = Boolean(d?.upgrade);
    const curVer = up.current_version || "dev";
    const latestVer = up.latest_version || "";
    const bump = up.update_available ? semverBump(curVer, latestVer) : "none";

    U.set(header, U.row(
      U.h1("Upgrade"),
      hasUpgrade ? U.bdg(up.update_available ? `${up.current_version || "dev"} -> ${latestVer || "?"}` : `v${up.current_version || "dev"}`, "secondary") : null,
      hasUpgrade ? U.bdg(up.update_available ? "Update available" : "Up to date", up.update_available ? "secondary" : "primary") : null,
      bumpBadge(bump),
      up.platform ? U.bdg(up.platform) : null,
    ), U.row(
      U.btn("Check again", refresh, "refresh", "tonal"),
      Button({
        label: up.update_available ? `Upgrade ${latestVer}` : "Upgrade",
        variant: "primary",
        icon: "arrow-up-circle",
        disabled: l || s,
        onClick: () => ctx.ownerPost("Upgrade", "Install release.", "/api/v1/updates/upgrade", {}, "Upgraded.", refresh),
      }),
    ));

    if (l || s) {
      U.set(main, Skeleton({ lines: 4 }));
      return;
    }
    if (err) {
      U.set(main, U.Err(err));
      return;
    }

    const body = hasUpgrade
      ? U.crd("Core binary", U.stk(
        U.div("dg-rb",
          U.row(Icon("arrow-up-circle", { size: 18 }), U.el("strong", {}, `Current version: ${curVer}`)),
          bumpBadge(bump) || U.bdg(up.update_available ? "Update available" : "Up to date", up.update_available ? "secondary" : "primary", up.update_available ? "arrow-up-circle" : "check-circle"),
        ),
        U.div("dg-rb",
          U.sub(up.update_available
            ? `Release check found ${latestVer} for ${up.platform || "this platform"}.`
            : `Release check confirmed v${curVer} is current for ${up.platform || "this platform"}.`),
          latestVer ? U.bdg(`Latest: ${latestVer}`, "neutral") : null,
        ),
        up.platform ? U.sub(`Platform: ${up.platform}`) : null,
      ))
      : EmptyState({
        icon: "arrow-up-circle",
        title: "No upgrade data",
        description: "Run Check again to inspect the latest core release.",
      });

    U.set(main, d?.upgrade_error ? U.Err(d.upgrade_error) : null, body);
  };

  const load = async (force = false) => {
    const mySeq = ++loadSeq;
    if (!force && d) {
      l = false;
      draw();
    } else {
      l = true;
      err = "";
      draw();
    }
    try {
      const next = await ctx.api("/api/v1/updates");
      if (mySeq !== loadSeq || !main.isConnected) return;
      const unchanged = !force && d && JSON.stringify(next) === JSON.stringify(d);
      d = next;
      upgradeCache = next;
      err = "";
      l = false;
      if (!unchanged) draw();
    } catch (e) {
      if (mySeq !== loadSeq || !main.isConnected) return;
      if (!d) err = e.message;
      l = false;
      draw();
    }
  };

  load();
}
