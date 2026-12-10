"""App entry point. Run:  python app.py  ->  http://localhost:8000"""
from flask import Flask, render_template

import auth
import routes
from db import close_db

HOST = "127.0.0.1"
PORT = 8000  # not 5000: macOS AirPlay Receiver grabs port 5000


def create_app():
    app = Flask(__name__)
    app.teardown_appcontext(close_db)

    app.register_blueprint(auth.bp)    # Groupmate A
    app.register_blueprint(routes.bp)  # Groupmate B

    @app.context_processor
    def inject_user():
        # Makes `current_user` available in every template
        return {"current_user": auth.get_current_user()}

    @app.route("/")
    def index():
        # Public page: anonymous visitors can see this
        return render_template("index.html")

    return app


if __name__ == "__main__":
    create_app().run(host=HOST, port=PORT, debug=False)
