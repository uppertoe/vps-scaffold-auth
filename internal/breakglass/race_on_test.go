//go:build race

package breakglass

// raceSlowdown stretches within's hang guard under the race detector, which
// runs this drawing code several times slower. The budgets under test count
// work, not time, so only the guard against a hang needs the room.
const raceSlowdown = 10
