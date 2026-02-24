#!/usr/bin/env bash


# MAKE THIS SCRIPT TO APPLY TO ALL DIRECTORIES WHERE requirements.txt FILES ARE...

pip install --platform manylinux2014_x86_64 --target=requirements/python --implementation cp --python-version 3.14 --only-binary=:all: --upgrade -r requirements.txt
