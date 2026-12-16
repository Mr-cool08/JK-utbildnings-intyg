{
    try {
        sessionStorage.removeItem("admin_last_personnummer");
    } catch {
        // Lagring kan vara avstängd i webbläsaren.
    }

    const menu = document.querySelector(".admin-menu");
    const narrow = matchMedia("(max-width: 760px)");
    const syncMenu = () => {
        if (menu) menu.open = !narrow.matches;
    };
    narrow.addEventListener("change", syncMenu);
    syncMenu();
    document.getElementById("admin-main")?.addEventListener("focusin", () => {
        if (menu?.open && narrow.matches) menu.open = false;
    });

    const changed = new Set();
    const warnBeforeLeaving = (event) => {
        if (changed.size === 0) return;
        event.preventDefault();
        event.returnValue = "";
    };
    for (const form of document.querySelectorAll("form[data-track-changes], form[data-admin-edit]")) {
        const rememberChange = () => {
            changed.add(form);
            window.addEventListener("beforeunload", warnBeforeLeaving);
        };
        form.addEventListener("input", rememberChange);
        form.addEventListener("change", rememberChange);
        form.addEventListener("submit", () => {
            changed.delete(form);
            if (changed.size === 0) window.removeEventListener("beforeunload", warnBeforeLeaving);
        });
    }

    const reset = document.querySelector("form[data-admin-reset]");
    if (reset) {
        const secret = location.hash.slice(1);
        if (/^[A-Za-z0-9_-]{43}$/.test(secret)) {
            reset.elements.token.value = secret;
            history.replaceState(null, "", location.pathname);
        } else {
            reset.querySelector("button").disabled = true;
            reset.querySelector("[data-reset-error]").hidden = false;
        }
    }
}

// Copyright (c) Liam Suorsa and Mika Suorsa
