(function () {
	var cfg = window.login_armor_onboarding;
	var cards = document.querySelector('[data-la-onboard-cards]');
	var panel = document.querySelector('[data-la-onboard-report]');

	function el(tag, cls, text) {
		var node = document.createElement(tag);
		if (cls) { node.className = cls; }
		// textContent throughout: every label and detail below is a translated
		// string coming back from the server, and a report about security that
		// injected markup would be its own defect.
		if (text !== undefined && text !== null) { node.textContent = text; }
		return node;
	}

	// One line of the report. `was` is the state before the writes, `state` the
	// state after: the pair is the only thing that can say "I turned this on"
	// rather than "this is on", which is the whole reason the server sends it.
	function chipFor(item) {
		if (item.state === 'partial') { return [cfg.l10n.partial, 'partial']; }
		if (item.state !== 'on') { return [cfg.l10n.failed, 'failed']; }
		return item.was === 'on' ? [cfg.l10n.already, 'on'] : [cfg.l10n.now, 'now'];
	}

	function renderReport(items) {
		panel.textContent = '';
		panel.appendChild(el('h2', null, cfg.l10n.title));
		panel.appendChild(el('p', null, cfg.l10n.lead));

		var list = el('ul', 'la-onboarding__list');
		items.forEach(function (item) {
			var row = el('li', 'la-onboarding__row');
			var link = el('a', null, item.label);
			link.href = cfg.settings + '#' + String(item.section || '');
			row.appendChild(link);
			if (item.detail) { row.appendChild(el('span', 'la-onboarding__detail', item.detail)); }
			var chip = chipFor(item);
			row.appendChild(el('span', 'la-onboarding__chip la-onboarding__chip--' + chip[1], chip[0]));
			list.appendChild(row);
		});
		panel.appendChild(list);

		var go = el('a', 'la-onboarding__btn la-onboarding__btn--primary', cfg.l10n.continue);
		go.href = cfg.settings;
		panel.appendChild(go);

		if (cards) { cards.hidden = true; }
		panel.hidden = false;
		panel.focus();
	}

	function fail(el0, label) {
		if (el0) { el0.removeAttribute('disabled'); el0.textContent = label; }
		panel.textContent = '';
		panel.appendChild(el('p', 'la-onboarding__error', cfg.l10n.error));
		panel.hidden = false;
		panel.focus();
	}

	function choose(mode, node) {
		var label = node ? node.textContent : '';
		if (node) { node.setAttribute('disabled', 'disabled'); node.textContent = cfg.l10n.working; }
		var body = 'action=login_armor_onboard&nonce=' + encodeURIComponent(cfg.nonce) + '&mode=' + encodeURIComponent(mode);
		fetch(cfg.ajaxUrl, {
			method: 'POST',
			credentials: 'same-origin',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: body
		}).then(function (r) { return r.json(); }).then(function (json) {
			var items = json && json.success && json.data && json.data.summary && json.data.summary.items;
			// No report means no proof. Saying "applied" on a response that
			// carries nothing to check is the failure this screen was reported
			// for, so an answer without items is treated as a failure.
			if (!items || !items.length) { fail(node, label); return; }
			renderReport(items);
		}).catch(function () {
			fail(node, label);
		});
	}

	document.querySelectorAll('[data-la-onboard]').forEach(function (node) {
		node.addEventListener('click', function (e) {
			e.preventDefault();
			choose(node.getAttribute('data-la-onboard'), node);
		});
	});
})();
