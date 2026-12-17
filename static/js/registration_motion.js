(() => {
  const { gsap, ScrollTrigger } = window;
  if (!gsap) return;
  if (ScrollTrigger) gsap.registerPlugin(ScrollTrigger);

  const ease = 'power3.out';
  const timeline = () => gsap.timeline({ defaults: { ease, duration: .24 } });
  const rect = element => element?.getBoundingClientRect();
  const activeTab = root => root.querySelector('.switch [aria-current="page"]');
  const contacts = root => [...root.querySelectorAll('.contact label[for="name"], .contact label[for="email"]')];
  let media;

  // # The destination is only known after the new page has been inserted.
  function capture(root) {
    const active = activeTab(root);
    const art = root.querySelector('.art-window .art:not(.outgoing)');
    const before = active ? {
      account: active.dataset.account,
      source: rect(art),
      panel: rect(root.querySelector('.form-panel')),
      selector: rect(active.querySelector('.selector')),
      labels: contacts(root).map(label => rect(label).top),
    } : {
      cards: Object.fromEntries([...root.querySelectorAll('.option[data-account]')]
        .map(card => [card.dataset.account, rect(card.querySelector('.art'))])),
    };
    media?.revert();
    media = null;
    if (before.source?.width) before.art = art.cloneNode(true);
    return before;
  }

  function draw(tl, path, at, duration = .24) {
    if (!path) return;
    const length = path.getTotalLength() + 1;
    tl.fromTo(path, { strokeDasharray: length, strokeDashoffset: length }, {
      strokeDashoffset: 0, duration, ease: 'power2.out',
      clearProps: 'strokeDashoffset,strokeDasharray',
    }, at);
  }

  function progress(root, tl) {
    const step = root.querySelector('.progress [aria-current="step"]');
    if (!step) return;
    draw(tl, step.previousElementSibling?.querySelector('path'), 0, .18);
    tl.from(step.querySelector('span'), { scale: .8, opacity: .6, duration: .19 }, .10);
  }

  function assemble(root, tl, mobile) {
    const paper = root.querySelector('.diploma');
    const office = root.querySelector('.office');
    tl.addLabel('paper', .035)
      .from(paper.querySelector('.cover'), {
        rotation: -4, x: -9, y: 7, transformOrigin: '50% 90%', opacity: .4,
      }, 'paper')
      .from(paper.querySelector('.paper'), {
        rotation: 5, y: -16, x: 8, opacity: .4, transformOrigin: '50% 90%',
      }, 'paper+=0.05')
      .from(paper.querySelector('.medal'), {
        scale: 1.44, rotation: -13, opacity: 0, transformOrigin: '50% 42%', duration: .19,
      }, 'paper+=0.25');
    draw(tl, paper.querySelector('.signature'), 'paper+=0.16');
    draw(tl, paper.querySelector('.tick'), 'paper+=0.36', .16);
    tl.addLabel('office', mobile ? .09 : .14)
      .from(office.querySelector('.sun'), { y: 28, opacity: .2 }, 'office')
      .from(office.querySelectorAll('.tower, .wing'), {
        scaleY: .38, opacity: .28, stagger: .045, transformOrigin: '50% 100%',
      }, 'office')
      .from(office.querySelector('.flag'), {
        scaleX: .25, transformOrigin: '0% 50%', duration: .2,
      }, 'office+=0.14')
      .from(office.querySelectorAll('.tower .windows use'), {
        fill: '#9e2936', duration: .18, stagger: { each: .045, from: 'end' },
      }, 'office+=0.18')
      .from(root.querySelectorAll('.option .art > path:nth-last-of-type(-n+2)'), {
        scale: .72, opacity: 0, stagger: .033, transformOrigin: 'center', duration: .19,
      }, 'office+=0.25');
  }

  function cardInteraction(card, pointer, signal) {
    const art = card.querySelector('.art');
    const hover = timeline().pause();
    if (art.classList.contains('diploma')) {
      hover.to(art.querySelector('.cover-hover'), { rotation: 7, transformOrigin: '50% 90%' }, 0)
        .to(art.querySelector('.paper-hover'), { rotation: -4, y: -3, transformOrigin: '50% 90%' }, 0)
        .to(art.querySelector('.medal-hover'), { y: -3, scale: 1.09, transformOrigin: 'center' }, 0);
    } else {
      hover.to(art.querySelector('.flag'), { skewY: -9, scaleX: 1.16, transformOrigin: '0% 50%' }, 0)
        .to(art.querySelectorAll('.wing .windows use'), { fill: '#ffb334', stagger: .026, duration: .14 }, 0);
    }
    const show = () => hover.timeScale(1).play();
    const hide = () => hover.timeScale(1.45).reverse();
    card.addEventListener('focus', show, { signal });
    card.addEventListener('blur', hide, { signal });
    if (!pointer) return;
    const [x, y, turn] = ['x', 'y', 'rotation'].map(axis => gsap.quickTo(art, axis, { duration: .26, ease }));
    card.addEventListener('pointerenter', show, { signal });
    card.addEventListener('pointermove', event => {
      const box = rect(card);
      const dx = (event.clientX - box.left) / box.width - .5;
      x(dx * 14);
      y(((event.clientY - box.top) / box.height - .5) * 9 - 3);
      turn(dx * 5);
    }, { signal, passive: true });
    card.addEventListener('pointerleave', () => {
      x(0);
      y(0);
      turn(0);
      hide();
    }, { signal });
  }

  function travel(tl, art, from) {
    const to = rect(art);
    if (!from?.width || !to?.width || from.bottom < 0 || from.top > innerHeight) return;
    tl.from(art, {
      x: from.left + from.width / 2 - to.left - to.width / 2,
      y: from.top + from.height / 2 - to.top - to.height / 2,
      scale: from.width / to.width, transformOrigin: '50% 50%',
      duration: .28, clearProps: 'transform',
    }, 0);
  }

  function swapArtwork(tl, art, outgoing, direction, signal) {
    if (!art.getClientRects().length) return;
    const left = 'polygon(-20% 0%, -20% 0%, 0% 100%, 0% 100%)';
    const right = 'polygon(100% 0%, 100% 0%, 120% 100%, 120% 100%)';
    const full = 'polygon(-20% 0%, 100% 0%, 120% 100%, 0% 100%)';
    if (outgoing) {
      const remove = () => outgoing.remove();
      outgoing.classList.add('outgoing');
      art.after(outgoing);
      signal.addEventListener('abort', remove, { once: true });
      tl.fromTo(outgoing, { clipPath: full }, {
        clipPath: direction > 0 ? left : right, duration: .28, onComplete: remove,
      }, 0);
    }
    tl.fromTo(art, { clipPath: direction > 0 ? right : left }, {
      clipPath: full, duration: .28, clearProps: 'clipPath',
    }, 0);
  }

  function formEntrance(root, tl, before, mobile, signal) {
    const active = activeTab(root);
    const account = active.dataset.account;
    const direction = account === 'private' ? -1 : 1;
    const distance = direction * (mobile ? 9 : 18);
    const panel = root.querySelector('.form-panel');
    const selector = active.querySelector('.selector');
    const art = root.querySelector('.art-window .art');
    const from = before?.cards?.[account];
    if (from) travel(tl, art, from);
    else swapArtwork(tl, art, before?.account !== account && before?.art, direction, signal);

    tl.addLabel('details', .055);
    if (before?.panel) {
      const after = rect(panel);
      const shift = before.selector.left - rect(selector).left;
      tl.from(selector, { x: shift, duration: .215, clearProps: 'transform' }, 0)
        .from(panel, { y: before.panel.top - after.top, clearProps: 'transform' }, 0)
        .from(panel.querySelector('.panel-shell'), {
          scaleY: gsap.utils.clamp(.58, 1.65, before.panel.height / after.height),
          transformOrigin: '50% 0%', clearProps: 'transform',
        }, 0);
      contacts(panel).forEach((label, index) => {
        const y = before.labels[index] - rect(label).top;
        tl.from(label.closest('.field'), { y, clearProps: 'transform' }, 0);
      });
    } else {
      progress(root, tl);
      if (from) tl.from(panel, { y: 12, opacity: .48, clearProps: 'transform,opacity' }, 0);
      tl.from(selector, { scaleX: .76, transformOrigin: 'left', opacity: .5 }, 0)
        .from(panel.querySelectorAll('.contact .field'), {
          x: -distance, opacity: .45, stagger: .035, clearProps: 'transform,opacity',
        }, 'details');
    }
    draw(tl, active.querySelector('svg path'), .04, .205);
    tl.from(root.querySelectorAll('.explanation h1, .explanation p, .explanation .rate'), {
      x: distance, opacity: .38, stagger: .024, clearProps: 'transform,opacity',
    }, 0).from(panel.querySelectorAll('form > .field, form > .fields:not(.contact), .contact h2'), {
      x: distance, opacity: .28, stagger: .033, clearProps: 'transform,opacity',
    }, 'details');
  }

  function companyScroll(root, signal) {
    const office = root.querySelector('.art-window .office:not(.outgoing)');
    if (!ScrollTrigger || !office?.getClientRects().length) return;
    const form = root.querySelector('.apply-form');
    const windows = [...office.querySelectorAll('.windows use')].reverse();
    const daylight = gsap.timeline({
      defaults: { ease: 'none' },
      scrollTrigger: { trigger: form, start: 0, end: 'max', scrub: .32, invalidateOnRefresh: true },
    });
    daylight.to(office.querySelector('.sun'), { x: -18, y: -12, duration: 1 }, 0)
      .to(windows, { fill: '#ffce67', duration: .18, stagger: .11 }, .04);
    const observer = new ResizeObserver(() => daylight.scrollTrigger.refresh());
    observer.observe(form);
    signal.addEventListener('abort', () => observer.disconnect(), { once: true });
  }

  function confirmation(root, tl, signal) {
    const seal = root.querySelector('.result .seal');
    progress(root, tl);
    tl.from(root.querySelector('.result'), {
      scale: .955, transformOrigin: '50% 20%', opacity: .5, clearProps: 'transform,opacity',
    }, 0).addLabel('confirmed', .075)
      .from(seal, { scale: 1.28, opacity: 0, transformOrigin: '50% 50%' }, 'confirmed')
      .from(root.querySelectorAll('.result p'), { y: 5, opacity: .25, stagger: .045, duration: .19 }, 'confirmed');
    draw(tl, seal.querySelector('path'), 'confirmed+=0.08', .29);
    const rays = Array.from({ length: 8 }, (_, i) => {
      const ray = document.createElement('span');
      ray.className = 'ray';
      ray.setAttribute('aria-hidden', 'true');
      seal.append(ray);
      gsap.set(ray, { rotation: i * 45, y: -43, transformOrigin: '50% 43px' });
      return ray;
    });
    const remove = () => rays.forEach(ray => ray.remove());
    signal.addEventListener('abort', remove, { once: true });
    tl.fromTo(rays, { scaleY: .72, opacity: 0 }, { scaleY: 1, duration: .14, opacity: 1 }, 'confirmed+=0.08')
      .to(rays, { scaleY: 1.29, opacity: 0, duration: .18, onComplete: remove }, 'confirmed+=0.22');
  }

  function play(root, before) {
    media?.revert();
    media = gsap.matchMedia();
    let first = true;
    media.add({
      motion: '(prefers-reduced-motion: no-preference)',
      pointer: '(hover: hover) and (pointer: fine)',
      mobile: '(max-width: 760px)',
    }, context => {
      const { motion, pointer, mobile } = context.conditions;
      const enter = first;
      first = false;
      if (!motion) return;
      root.dataset.animated = '';
      const controller = new AbortController();
      const { signal } = controller;
      const tl = timeline();
      if (root.querySelector('.choice')) {
        if (enter) {
          progress(root, tl);
          if (!before) assemble(root, tl, mobile);
          else if (before.source) travel(tl, root.querySelector(`.option[data-account="${before.account}"] .art`), before.source);
          tl.from(root.querySelectorAll('.option strong, .option .description, .option .cost'), {
            y: 7, opacity: .5, stagger: { amount: .08 }, duration: .23,
          }, .04);
        }
        root.querySelectorAll('.option').forEach(card => cardInteraction(card, pointer, signal));
      } else if (activeTab(root)) {
        companyScroll(root, signal);
        if (enter) formEntrance(root, tl, before, mobile, signal);
      } else if (enter && root.querySelector('.result .seal')) {
        confirmation(root, tl, signal);
      }
      before = null;
      const settle = () => { if (tl.progress() < 1) tl.progress(1); };
      root.addEventListener('focusin', settle, { signal });
      root.addEventListener('pointerdown', settle, { signal, passive: true });
      return () => {
        controller.abort();
        root.removeAttribute('data-animated');
      };
    }, root);
  }

  window.registrationMotion = { capture, play };
})();

// # Copyright (c) Liam Suorsa and Mika Suorsa
