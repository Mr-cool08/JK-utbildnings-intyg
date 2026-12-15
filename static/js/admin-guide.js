(() => {
    const guide = document.querySelector(".guide");
    const query = guide.querySelector("#guide-query");
    const topic = guide.querySelector("#guide-topic");
    const buttons = guide.querySelectorAll(".guide-buttons button");
    const heading = guide.querySelector(".guide-heading");
    const status = heading.querySelector("[role=status]");
    const empty = guide.querySelector(".guide-empty");
    const more = guide.querySelector(".guide-more");

    function normalize(text) {
        return text.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f-]/g, "");
    }

    const sections = Array.from(guide.querySelectorAll(".guide-section"), section => {
        const title = section.querySelector("h2");
        const questions = Array.from(section.querySelectorAll("details"), item => ({
            item,
            text: normalize(title.textContent + " " + item.textContent),
        }));
        return {section, title, questions};
    });
    const total = guide.querySelectorAll("details").length;

    function filter(showAll = false) {
        const words = normalize(query.value).split(/\s+/).filter(Boolean);
        const overview = !showAll && !words.length && !topic.value;
        let count = 0;
        for (const {section, title, questions} of sections) {
            const selected = !topic.value || section.dataset.topic === topic.value;
            title.hidden = overview || Boolean(topic.value);
            // Den första frågan i varje ämne visas bland vanliga frågor.
            for (const [index, {item, text}] of questions.entries()) {
                item.hidden = !selected || (overview && index > 0) ||
                    !words.every(word => text.includes(word));
                if (item.hidden) item.open = false;
                else count++;
            }
            section.hidden = !section.querySelector("details:not([hidden])");
        }
        for (const button of buttons) {
            button.setAttribute("aria-pressed", String(topic.value === button.value));
        }
        const title = heading.querySelector("h2");
        if (topic.value) title.textContent = topic.selectedOptions[0].textContent;
        else if (words.length) title.textContent = "Sökresultat";
        else title.textContent = overview ? "Vanliga frågor" : "Alla frågor";

        if (!count) status.textContent = "Inga träffar";
        else if (overview) status.textContent = count + " av " + total + " frågor";
        else if (words.length) status.textContent = count === 1 ? "1 träff" : count + " träffar";
        else status.textContent = count === 1 ? "1 fråga" : count + " frågor";
        empty.hidden = count > 0;
        more.hidden = !overview;
    }

    for (const button of buttons) {
        button.addEventListener("click", () => {
            topic.value = button.value;
            filter();
        });
    }
    topic.addEventListener("change", () => filter());
    query.addEventListener("input", () => filter());
    empty.querySelector("button").addEventListener("click", () => {
        query.value = "";
        topic.value = "";
        filter();
        query.focus();
    });
    more.addEventListener("click", () => {
        filter(true);
        guide.querySelector("summary").focus();
    });

    filter();
    heading.hidden = false;
    guide.querySelector(".guide-search").hidden = false;
    guide.querySelector(".guide-topics").hidden = false;
})();

// Copyright (c) Liam Suorsa and Mika Suorsa
