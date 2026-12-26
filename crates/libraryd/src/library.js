"use strict";

// The first byte arrives only after the library has fetched and verified the whole file.
for (const link of document.querySelectorAll("a.read[data-remote]")) {
    link.addEventListener("click", async event => {
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey) return;
        event.preventDefault();
        if (link.ariaBusy === "true") return;
        const status = link.parentElement.querySelector(".progress");
        link.ariaBusy = "true";
        status.textContent = "Fetching…";
        try {
            const response = await fetch(link.href, {headers: {Range: "bytes=0-0"}});
            if (!response.ok) throw new Error((await response.json()).error);
            status.textContent = "";
            location.assign(link.href);
        } catch (error) {
            status.textContent = `Not available right now (${error.message}).`;
        } finally {
            link.ariaBusy = "false";
        }
    });
}
