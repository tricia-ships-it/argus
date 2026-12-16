// Live password checklist. Mirrors auth.password_problems on the server.
(function () {
  var list = document.getElementById("pw_check");
  if (!list) return;
  var input = document.getElementById(list.getAttribute("data-for"));
  if (!input) return;

  var rules = {
    len: function (v) { return v.length >= 8; },
    letter: function (v) { return /[A-Za-z]/.test(v); },
    number: function (v) { return /[0-9]/.test(v); },
    special: function (v) { return /[^A-Za-z0-9]/.test(v); }
  };
  var items = {};
  var nodes = list.querySelectorAll("li[data-rule]");
  for (var i = 0; i < nodes.length; i++) {
    items[nodes[i].getAttribute("data-rule")] = nodes[i];
  }

  function refresh() {
    var v = input.value || "";
    for (var key in rules) {
      if (!items[key]) continue;
      items[key].classList.toggle("ok", rules[key](v));
    }
  }
  input.addEventListener("input", refresh);
  refresh();
})();
