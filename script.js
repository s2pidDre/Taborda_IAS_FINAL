// Each Show button controls only the input beside it.
for (const button of document.querySelectorAll(".toggle")) {
  const input = document.getElementById(button.dataset.for);
  const label = input.labels[0].textContent.toLowerCase();
  button.hidden = false;
  button.addEventListener("click", () => {
    const reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    button.textContent = reveal ? "Hide" : "Show";
    button.setAttribute("aria-label", button.textContent + " " + label);
  });
}

// Python also checks these rules when the form is submitted.
const password = document.querySelector("[data-check-password]");
if (password) {
  const confirm = document.getElementById("confirm");
  function validate() {
    const length = Array.from(password.value).length;
    let error = "";
    if (length < 12 || length > 128) error = "Use a password between 12 and 128 characters.";
    else if (!/[A-Z]/.test(password.value)) error = "Include at least one uppercase letter (A-Z).";
    else if (!/[a-z]/.test(password.value)) error = "Include at least one lowercase letter (a-z).";
    else if (!/[0-9]/.test(password.value)) error = "Include at least one number (0-9).";
    else if (!/[\p{P}\p{S}]/u.test(password.value)) error = "Include a special character such as ! or @.";
    password.setCustomValidity(password.value ? error : "");
    confirm.setCustomValidity(confirm.value && confirm.value !== password.value ? "The passwords do not match." : "");
  }
  password.form.addEventListener("input", validate);
  password.form.addEventListener("submit", event => {
    validate();
    if (!password.form.reportValidity()) event.preventDefault();
  });
}
