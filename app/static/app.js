/* Крошка: живая корзина, шаг количества и проверка формы до отправки.
   Чистый JS без зависимостей. Цена берётся из data-price карточки,
   максимум — из data-max (остаток) и max="99" поля ввода.
   Если скрипт не загрузился — форма работает как раньше, серверной отправке
   он не мешает. */
(function () {
  "use strict";

  var form = document.querySelector(".menu-form");
  if (!form) return;

  var bar = form.querySelector("[data-cart-bar]");
  var text = form.querySelector("[data-cart-text]");
  var error = form.querySelector("[data-cart-error]");
  var comment = form.querySelector('input[name="comment"]');
  var jump = form.querySelector("[data-cart-jump]");
  var inputs = Array.prototype.slice.call(form.querySelectorAll('input[name^="qty_"]'));
  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function plural(n) {
    var n10 = n % 10, n100 = n % 100;
    if (n10 === 1 && n100 !== 11) return "позиция";
    if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) return "позиции";
    return "позиций";
  }

  function money(cents) {
    return (cents / 100).toFixed(2)
      .replace(".", ",")
      .replace(/\B(?=(\d{3})+(?!\d))/g, "\u00a0") + "\u00a0Br";
  }

  function maxOf(input) {
    var max = parseInt(input.getAttribute("max") || "99", 10);
    var stock = parseInt(input.getAttribute("data-max") || "99", 10);
    return Math.max(0, Math.min(max, stock));
  }

  function clamp(input) {
    var v = parseInt(input.value, 10);
    if (isNaN(v) || v < 0) v = 0;
    var m = maxOf(input);
    if (v > m) v = m;
    if (String(v) !== input.value) input.value = String(v);
    return v;
  }

  function hideError() {
    if (!error) return;
    error.hidden = true;
    error.textContent = "";
  }

  function showError(msg) {
    if (!error) return;
    error.textContent = msg;
    error.hidden = false;
  }

  function recalc() {
    var count = 0, sum = 0;
    inputs.forEach(function (input) {
      var qty = clamp(input);
      var card = input.closest(".card");
      if (card) card.classList.toggle("is-selected", qty > 0);
      if (qty > 0) {
        count += 1;
        sum += qty * (parseInt(card && card.getAttribute("data-price"), 10) || 0);
      }
    });
    if (bar) bar.hidden = count === 0;
    if (text) text.textContent = count + " " + plural(count) + " · " + money(sum);
    return { count: count, sum: sum };
  }

  form.addEventListener("click", function (e) {
    var btn = e.target.closest(".qty-btn");
    if (!btn) return;
    var wrap = btn.closest(".qty-stepper");
    var input = wrap && wrap.querySelector('input[name^="qty_"]');
    if (!input || input.disabled) return;
    var step = parseInt(btn.getAttribute("data-step") || "1", 10);
    input.value = String((parseInt(input.value, 10) || 0) + step);
    clamp(input);
    recalc();
    hideError();
  });

  inputs.forEach(function (input) {
    input.addEventListener("input", function () { recalc(); hideError(); });
    input.addEventListener("change", function () { recalc(); });
  });

  if (comment) {
    comment.addEventListener("input", hideError);
  }

  form.addEventListener("submit", function (e) {
    var state = recalc();
    if (state.count === 0) {
      e.preventDefault();
      showError("Выберите хотя бы одну позицию — нажмите «+» у товара.");
      return;
    }
    if (comment && comment.value.trim() === "") {
      e.preventDefault();
      comment.focus();
      showError("Добавьте комментарий к заказу — например, время, к которому нужно приготовить.");
      return;
    }
    if (comment && comment.value.length > 500) {
      e.preventDefault();
      showError("Комментарий длиннее 500 символов.");
      return;
    }
    var over = inputs.filter(function (i) {
      return (parseInt(i.value, 10) || 0) > maxOf(i);
    });
    if (over.length) {
      e.preventDefault();
      showError("Слишком много: в наличии меньше, чем выбрано.");
      return;
    }
  });

  if (jump) {
    jump.addEventListener("click", function () {
      var target = form.querySelector(".order-box");
      if (target) target.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "center" });
    });
  }

  recalc();
})();
