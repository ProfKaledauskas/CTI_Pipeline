// Intelligence topic keys (from the backend classifier) → display labels.
// The classifier is the relevance gate: every kept article has ≥1 topic.
export const TOPIC_LABELS = {
  cyber: 'Cyber',
  political: 'Political',
  terrorism: 'Terrorism',
  military: 'Military & Espionage',
}

export function topicLabel(key) {
  return TOPIC_LABELS[key] || key
}
