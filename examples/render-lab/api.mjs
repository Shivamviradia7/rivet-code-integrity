import { renderMessage } from './render.mjs';

export function handle(request, element) {
  const message = request.query.message;
  return renderMessage(element, message);
}
