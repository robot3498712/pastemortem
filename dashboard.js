'use strict';

const refreshNotice = document.getElementById('refreshing');
if (refreshNotice) {
    const check = async () => {
        try {
            const response = await fetch(refreshNotice.dataset.refreshUrl, {cache: 'no-store'});
            if (response.status === 401 || (response.ok && !(await response.json()).refreshing)) {
                window.location.reload();
                return;
            }
        } catch {
            // The snapshot can still be fetched on the next poll.
        }
        window.setTimeout(check, 2000);
    };
    window.setTimeout(check, 1500);
}

for (const button of document.querySelectorAll('[data-copy-target]')) {
    button.addEventListener('click', async () => {
        const field = document.getElementById(button.dataset.copyTarget);
        const result = document.getElementById(button.dataset.copyResult);
        try {
            await navigator.clipboard.writeText(field.value);
            result.textContent = 'Copied.';
        } catch {
            field.select();
            result.textContent = 'Text selected. Use your browser’s copy command.';
        }
    });
}
