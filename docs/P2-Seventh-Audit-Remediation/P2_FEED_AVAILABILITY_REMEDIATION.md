# Feed availability

A7-05 is corrected. Each legacy feed is read and verified against its own configured bytes, digest, purpose and time bounds. Curated and licence sources still require approved trusted hosts. MAL continues to derive confirmation from its verified OSV source. A failed auxiliary pin never supplies licence evidence. A valid MAL source remains usable and the route reports the auxiliary feed state. Loss of every usable source returns 503 with its standard sanitized reason. No retry loop was added.
