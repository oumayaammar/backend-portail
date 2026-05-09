from django.contrib.auth.hashers import make_password
from rest_framework import serializers

from .models import Budget, Category, RecurringTransaction, Transaction, User


class RegisterSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255)
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, min_length=6)
    currency = serializers.CharField(max_length=10, required=False, default="USD")


class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)


class ForgotPasswordSerializer(serializers.Serializer):
    email = serializers.EmailField()


class ResetPasswordSerializer(serializers.Serializer):
    token = serializers.CharField()
    new_password = serializers.CharField(write_only=True, min_length=6)


class UserProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "name", "email", "currency", "created_at"]
        read_only_fields = ["id", "email", "created_at"]


class UserProfileUpdateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255, required=False)
    currency = serializers.CharField(max_length=10, required=False)


class ChangePasswordSerializer(serializers.Serializer):
    old_password = serializers.CharField(write_only=True)
    new_password = serializers.CharField(write_only=True, min_length=6)


class CategorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Category
        fields = ["id", "user", "name", "type", "icon", "color", "is_default"]
        read_only_fields = ["id", "user", "is_default"]


class TransactionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Transaction
        fields = [
            "id",
            "user",
            "category",
            "amount",
            "type",
            "description",
            "date",
            "created_at",
        ]
        read_only_fields = ["id", "user", "created_at"]


class BudgetSerializer(serializers.ModelSerializer):
    progress = serializers.SerializerMethodField()
    remaining_amount = serializers.SerializerMethodField()
    is_exceeded = serializers.SerializerMethodField()

    class Meta:
        model = Budget
        fields = [
            "id",
            "user",
            "category",
            "amount_limit",
            "period",
            "start_date",
            "end_date",
            "progress",
            "remaining_amount",
            "is_exceeded",
        ]
        read_only_fields = ["id", "user", "progress", "remaining_amount", "is_exceeded"]

    def get_progress(self, obj):
        return obj.getProgress()

    def get_remaining_amount(self, obj):
        return obj.getRemainingAmount()

    def get_is_exceeded(self, obj):
        return obj.isExceeded()


class RecurringTransactionSerializer(serializers.ModelSerializer):
    class Meta:
        model = RecurringTransaction
        fields = [
            "id",
            "user",
            "category",
            "amount",
            "type",
            "frequency",
            "next_execution",
            "is_active",
        ]
        read_only_fields = ["id", "user", "is_active"]
