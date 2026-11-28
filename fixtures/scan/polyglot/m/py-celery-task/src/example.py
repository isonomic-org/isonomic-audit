@app.task
@celery.task(bind=True, max_retries=3)
@shared_task.task
@shared_task
   @shared_task(name="tasks.send_email")
send_email.delay(user_id, subject)
process_job.apply_async(args=[1, 2], countdown=10)
app = Celery("worker", broker="redis://localhost")