function showError(status, message) {
  location.href = "/error.html?" + new URLSearchParams({ code: status, message });
}

async function api(url, options) {
  try {
    const res = await fetch(url, options);
    const data = await res.json();
    if (res.ok) return data;
    showError(res.status, data.message);
  } catch (err) {
    showError(500, "Could not reach the server");
  }
  return null;
}

function postForm(url, form) {
  return api(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(Object.fromEntries(new FormData(form))),
  });
}
