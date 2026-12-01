import { randomBytes } from 'node:crypto';
import { renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';

export function recordFixtureCases(summary, observeCase) {
  const receipt = path.join(summary.evidenceDirectory, 'cases.json');
  const pending = receipt + '.pending';
  const write = file => writeFileSync(file, JSON.stringify(summary, null, 2) + '\n', { flag: 'wx', flush: true });
  function checkpoint() {
    write(pending);
    renameSync(pending, receipt);
  }

  // Claim this fresh directory before any case starts. Later writes replace
  // the complete receipt only after its successor is ready in the same directory.
  write(receipt);
  for (const trial of summary.cases) {
    trial.result = 'unknown';
    trial.challenge = randomBytes(16).toString('hex');
    checkpoint();
    try {
      trial.result = observeCase(trial);
    } catch (observationError) {
      summary.failure = observationError.message;
      try {
        checkpoint();
      } catch (checkpointError) {
        throw new AggregateError([observationError, checkpointError],
          `Observation for ${trial.scenario} failed (${observationError.message}). Saving its failure receipt also failed (${checkpointError.message}).`);
      }
      throw observationError;
    }
    checkpoint();
  }
}
