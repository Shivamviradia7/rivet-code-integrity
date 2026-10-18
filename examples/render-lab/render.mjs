// Intentionally unsafe fixture. Review the actual receiver and desired text/HTML contract.
export function renderMessage(element, value) {
  element.innerHTML = value;
  return element.innerHTML;
}
