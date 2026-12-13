// Directory filter and column sorting. Without JavaScript the table is
// shown as the server ordered it.
(function () {
  "use strict";
  var table = document.getElementById("directory-table");
  var tools = document.getElementById("directory-tools");
  var filter = document.getElementById("directory-filter");
  var count = document.getElementById("directory-count");
  if (!table || !tools || !filter) {
    return;
  }
  var body = table.tBodies[0];
  var rows = Array.prototype.slice.call(body.querySelectorAll("tr[data-node]"));
  if (rows.length === 0) {
    return;
  }
  tools.hidden = false;

  function cellKey(row, index) {
    var cell = row.cells[index];
    if (!cell) {
      return "";
    }
    var key = cell.getAttribute("data-sort");
    return (key !== null ? key : cell.textContent).replace(/\s+/g, " ").trim().toLowerCase();
  }

  function rowText(row) {
    var text = row.textContent;
    row.querySelectorAll("[title]").forEach(function (el) {
      text += " " + el.getAttribute("title");
    });
    return text.replace(/\s+/g, " ").toLowerCase();
  }

  var texts = rows.map(rowText);

  function applyFilter() {
    var words = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0;
    rows.forEach(function (row, i) {
      var match = words.every(function (w) { return texts[i].indexOf(w) >= 0; });
      row.hidden = !match;
      if (match) {
        shown++;
      }
    });
    count.textContent = words.length ? shown + " of " + rows.length + " nodes match." : "";
  }
  filter.addEventListener("input", applyFilter);

  var headers = Array.prototype.slice.call(table.tHead.rows[0].cells);
  var sortIndex = -1;
  var ascending = true;

  function sortBy(index) {
    ascending = index === sortIndex ? !ascending : true;
    sortIndex = index;
    var order = rows.map(function (row, i) { return { row: row, key: cellKey(row, index), i: i }; });
    order.sort(function (a, b) {
      var c = a.key.localeCompare(b.key, undefined, { numeric: true });
      return (ascending ? c : -c) || a.i - b.i;
    });
    order.forEach(function (o) { body.appendChild(o.row); });
    headers.forEach(function (th, i) {
      if (i === index) {
        th.setAttribute("aria-sort", ascending ? "ascending" : "descending");
      } else {
        th.removeAttribute("aria-sort");
      }
      var mark = th.querySelector(".sort-mark");
      if (mark) {
        mark.textContent = i === index ? (ascending ? " ▲" : " ▼") : "";
      }
    });
  }

  headers.forEach(function (th, index) {
    var button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-link p-0 fw-bold text-reset text-decoration-none";
    button.title = "Sort by " + th.textContent.trim();
    while (th.firstChild) {
      button.appendChild(th.firstChild);
    }
    var mark = document.createElement("span");
    mark.className = "sort-mark";
    mark.setAttribute("aria-hidden", "true");
    button.appendChild(mark);
    button.addEventListener("click", function () { sortBy(index); });
    th.appendChild(button);
  });
})();
