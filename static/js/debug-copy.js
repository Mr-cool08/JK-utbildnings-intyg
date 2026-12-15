(() => {
    const panel = document.querySelector(".debug-accounts");
    if (!panel) return;

    const status = panel.querySelector(".debug-copy-status");
    let activeCopy;
    let timer;

    function selectValue(code) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
    }

    async function copyValue(code) {
        if (navigator.clipboard?.writeText) {
            await navigator.clipboard.writeText(code.textContent);
            return true;
        }
        selectValue(code);
        if (!document.execCommand?.("copy")) return false;
        window.getSelection().removeAllRanges();
        return true;
    }

    function clearFeedback() {
        clearTimeout(timer);
        activeCopy?.button.classList.remove("is-copied");
        activeCopy = null;
        status.textContent = "";
    }

    for (const button of panel.querySelectorAll(".debug-copy")) {
        button.hidden = false;
        button.addEventListener("click", async () => {
            clearFeedback();
            const attempt = {button};
            activeCopy = attempt;
            const code = button.previousElementSibling;
            const copied = await copyValue(code).catch(() => false);
            if (attempt !== activeCopy) return;

            if (copied) {
                button.classList.add("is-copied");
                status.textContent = "Kopierat!";
            } else {
                selectValue(code);
                status.textContent = "Kunde inte kopiera. Kopiera det markerade värdet manuellt.";
            }
            timer = setTimeout(clearFeedback, copied ? 2000 : 5000);
        });
    }
    panel.addEventListener("toggle", () => {
        if (!panel.open) clearFeedback();
    });
})();

/* Copyright (c) Liam Suorsa and Mika Suorsa */
