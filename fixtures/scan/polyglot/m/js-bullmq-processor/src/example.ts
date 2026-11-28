const worker = new Worker('emails', async (job) => {});
new Worker("payments", processPayment, { connection })
const queue = new Queue('emails', { connection })
new Queue("notifications")
queue.process(async (job) => { return doWork(job) })
const { userId, payload } = job.data;
console.log(job.data.email)