(defroutes app-routes
  (GET "/" [] "Hello"))
(defroutes api
  (POST "/users" req (create-user req)))
  (GET "/users/:id" [id] (get-user id))
  (PUT "/users/:id" [id :as req] (update-user id req))
  (DELETE "/users/:id" [id] (delete-user id))
  (PATCH "/users/:id" [id :as req] (patch id req))
  (ANY "/healthz" [] "ok")
(defn handler [request] (response "hi"))
(defn login [req] (-> req :params :user))
(-> handler
    (wrap-authentication backend)
    (wrap-authorization backend))
(wrap-cors handler)
(wrap-csrf handler)