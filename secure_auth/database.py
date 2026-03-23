from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase

class Base(DeclarativeBase):
    pass

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///auth.db"
db = SQLAlchemy(model_class=Base)
db.init_app(app)

def init_db():
    from models import User
    with app.app_context():
        db.create_all()