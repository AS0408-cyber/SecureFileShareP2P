using System;

namespace SecureFileShareP2P.Models
{
    /// Represents the sender of a chat message.
    public enum MessageSender
    {
        LocalUser,  // You
        RemoteUser, // The other person
        System      // For status messages like "[Connection lost]"
    }

    /// Represents a single message in a chat conversation.
    public class ChatMessage
    {
        public string Content { get; set; }
        public MessageSender Sender { get; set; }
        public DateTime Timestamp { get; set; }
    }
}