interface Job {
    id: number;
    label: string;
}

function makeProcessor(multiplier: number) {
    let completed = 0;

    return async function processJob(job: Job) {
        const details = {
            job,
            history: ['created'],
            metadata: { multiplier },
        };

        await Promise.resolve();
        debugger;

        await new Promise<void>((resolve) => {
            setTimeout(resolve, 25);
        });

        completed += 1;
        details.history.push('complete');

        const result = job.id * multiplier;
        console.log(job.label, { result, completed, details });

        return result;
    };
}

const processJob = makeProcessor(7);

for (const job of [
    { id: 1, label: 'first' },
    { id: 2, label: 'second' },
]) {
    await processJob(job);
}

const { describe } = await import('./late.ts');
console.log(describe(42));

try {
    throw new Error('A caught exception for the debugger');
} catch (error) {
    console.warn(error.message);
}
