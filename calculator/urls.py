from django.urls import path

from . import views

urlpatterns = [
    path('', views.cidr, name='cidr'),
    path('subnet/', views.subnet, name='subnet'),
]
