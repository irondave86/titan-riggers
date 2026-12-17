/* Titan gallery page: builds the photo grid and Videos / Time-lapse section
   from gallery-data.js, and runs the click-to-enlarge lightbox. No libraries. */
(function () {
  "use strict";
  var data = window.TITAN_GALLERY || { photos: [], videos: [] };
  var photos = (data.photos || []).filter(function (p) { return p && p.src; });
  var grid = document.getElementById("galleryGrid");

  function el(tag, attrs) {
    var e = document.createElement(tag);
    for (var k in attrs) {
      if (attrs[k] === undefined || attrs[k] === null) continue;
      if (k === "text") e.textContent = attrs[k];
      else e.setAttribute(k, attrs[k]);
    }
    return e;
  }

  // "IMG_1.jpeg" -> "thumbs/IMG_1.jpeg"; a path keeps its folder: "a/b.jpg" -> "a/thumbs/b.jpg"
  function thumbPath(src) {
    var s = String(src);
    if (/^(https?:)?\/\//i.test(s) || /(^|\/)thumbs\//.test(s)) return s;
    var k = s.lastIndexOf("/");
    return s.slice(0, k + 1) + "thumbs/" + s.slice(k + 1);
  }

  /* ---------- Photo grid ---------- */
  var items = [];
  if (grid && !grid.children.length) {
    photos.forEach(function (p, i) {
      var caption = p.caption || "";
      var a = el("a", { href: p.src, "class": "g-item", "aria-label": "Enlarge photo: " + (caption || "photo " + (i + 1)) });
      // Thumbnail: p.thumb if given, otherwise thumbs/<file name>.
      // If the thumbnail is missing, fall back to the full photo.
      var thumb = p.thumb || thumbPath(p.src);
      var img = el("img", {
        src: thumb,
        alt: caption,
        width: p.thumbWidth || (thumb !== p.src ? 540 : p.width),
        height: p.thumbHeight || (thumb !== p.src ? 720 : p.height),
        loading: i < 4 ? "eager" : "lazy",
        decoding: "async",
        fetchpriority: i === 0 ? "high" : null
      });
      if (thumb !== p.src) {
        (function (img, full) {
          img.addEventListener("error", function () {
            if (img.getAttribute("src") !== full) {
              img.removeAttribute("width");
              img.removeAttribute("height");
              img.setAttribute("src", full);
            }
          });
        })(img, p.src);
      }
      a.appendChild(img);
      if (p.showCaption && caption) a.appendChild(el("span", { "class": "g-cap", text: caption }));
      grid.appendChild(a);
      items.push({ src: p.src, caption: caption, link: a });
    });
  }

  /* ---------- Lightbox ---------- */
  var lb = null, lbImg, lbCap, lbCount, lbPrev, lbNext, lbClose;
  var current = -1, lastFocus = null, touchX = null, touchY = null;

  function buildLightbox() {
    lb = el("div", { "class": "lb", role: "dialog", "aria-modal": "true", "aria-label": "Photo viewer", hidden: "" });
    lbClose = el("button", { type: "button", "class": "lb-btn lb-close", "aria-label": "Close photo viewer", text: "\u00d7" });
    lbPrev = el("button", { type: "button", "class": "lb-btn lb-prev", "aria-label": "Previous photo", text: "\u2039" });
    lbNext = el("button", { type: "button", "class": "lb-btn lb-next", "aria-label": "Next photo", text: "\u203a" });
    lbImg = el("img", { "class": "lb-img", alt: "", decoding: "async" });
    lbCap = el("p", { "class": "lb-cap", id: "lbCaption" });
    lbCount = el("p", { "class": "lb-count", "aria-live": "polite" });
    var fig = el("figure", { "class": "lb-fig" });
    fig.appendChild(lbImg);
    fig.appendChild(lbCap);
    lb.appendChild(lbClose);
    lb.appendChild(lbPrev);
    lb.appendChild(fig);
    lb.appendChild(lbNext);
    lb.appendChild(lbCount);
    document.body.appendChild(lb);

    lbClose.addEventListener("click", close);
    lbPrev.addEventListener("click", function () { show(current - 1); });
    lbNext.addEventListener("click", function () { show(current + 1); });
    lb.addEventListener("click", function (e) {
      if (e.target === lb || e.target === fig) close();
    });
    lb.addEventListener("touchstart", function (e) {
      if (e.touches.length !== 1) { touchX = null; return; }
      touchX = e.touches[0].clientX;
      touchY = e.touches[0].clientY;
    }, { passive: true });
    lb.addEventListener("touchend", function (e) {
      if (touchX === null) return;
      var t = e.changedTouches[0];
      var dx = t.clientX - touchX, dy = t.clientY - touchY;
      touchX = null;
      if (Math.abs(dx) > 40 && Math.abs(dx) > Math.abs(dy) * 1.2) show(current + (dx < 0 ? 1 : -1));
      else if (dy > 90 && Math.abs(dy) > Math.abs(dx) * 1.2) close();
    }, { passive: true });
  }

  function show(i) {
    var n = items.length;
    if (!n) return;
    current = (i + n) % n;
    var it = items[current];
    lbImg.src = it.src;
    lbImg.alt = it.caption;
    lbCap.textContent = it.caption;
    lbCount.textContent = (current + 1) + " / " + n;
    // Preload neighbours
    [current + 1, current - 1].forEach(function (j) {
      var p = new Image();
      p.src = items[(j + n) % n].src;
    });
  }

  function open(i) {
    if (!lb) buildLightbox();
    lastFocus = document.activeElement;
    show(i);
    lb.hidden = false;
    document.documentElement.classList.add("lb-open");
    lbClose.focus();
  }

  function close() {
    if (!lb || lb.hidden) return;
    lb.hidden = true;
    document.documentElement.classList.remove("lb-open");
    var back = items[current] && items[current].link;
    (back || lastFocus) && (back || lastFocus).focus();
  }

  if (grid) {
    grid.addEventListener("click", function (e) {
      var a = e.target.closest ? e.target.closest("a.g-item") : null;
      if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return;
      var idx = items.findIndex(function (it) { return it.link === a; });
      if (idx < 0) return;
      e.preventDefault();
      open(idx);
    });
  }

  document.addEventListener("keydown", function (e) {
    if (!lb || lb.hidden) return;
    if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "ArrowRight") { e.preventDefault(); show(current + 1); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); show(current - 1); }
    else if (e.key === "Home") { e.preventDefault(); show(0); }
    else if (e.key === "End") { e.preventDefault(); show(items.length - 1); }
    else if (e.key === "Tab") {
      var f = [lbClose, lbPrev, lbNext];
      var at = f.indexOf(document.activeElement);
      e.preventDefault();
      var next = e.shiftKey ? at - 1 : at + 1;
      f[(next + f.length) % f.length].focus();
    }
  });

  /* ---------- Videos / Time-lapse ---------- */
  function youtubeId(v) {
    var s = String(v || "").trim();
    if (/^[\w-]{11}$/.test(s)) return s;
    var m = s.match(/(?:youtu\.be\/|youtube(?:-nocookie)?\.com\/(?:watch\?(?:.*&)?v=|embed\/|shorts\/|live\/))([\w-]{11})/);
    return m ? m[1] : null;
  }

  var section = document.getElementById("videos");
  var vgrid = document.getElementById("videoGrid");
  var videos = (data.videos || []).filter(function (v) { return v && (v.mp4 || v.youtube); });
  var added = 0;
  if (section && vgrid) {
    videos.forEach(function (v) {
      var caption = v.caption || "";
      var card = el("figure", { "class": "v-card" });
      var media = el("div", { "class": "v-media" });
      if (v.mp4) {
        media.appendChild(el("video", {
          controls: "",
          preload: "none",
          playsinline: "",
          poster: v.poster || null,
          src: v.mp4,
          "aria-label": caption || "Video"
        }));
      } else {
        var id = youtubeId(v.youtube);
        if (!id) return;
        var btn = el("button", {
          type: "button",
          "class": "v-facade",
          "aria-label": "Play video: " + (caption || "YouTube video")
        });
        btn.appendChild(el("img", {
          src: v.poster || ("https://i.ytimg.com/vi/" + id + "/hqdefault.jpg"),
          alt: "",
          loading: "lazy",
          decoding: "async"
        }));
        btn.appendChild(el("span", { "class": "v-play", "aria-hidden": "true" }));
        btn.addEventListener("click", function () {
          var frame = el("iframe", {
            src: "https://www.youtube-nocookie.com/embed/" + id + "?autoplay=1&rel=0",
            title: caption || "YouTube video",
            allow: "accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share",
            allowfullscreen: "",
            referrerpolicy: "strict-origin-when-cross-origin"
          });
          media.replaceChild(frame, btn);
          frame.focus();
        });
        media.appendChild(btn);
      }
      card.appendChild(media);
      if (caption) card.appendChild(el("figcaption", { text: caption }));
      vgrid.appendChild(card);
      added++;
    });
    section.hidden = added === 0;
  }
})();
