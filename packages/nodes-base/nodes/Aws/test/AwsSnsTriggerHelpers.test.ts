import { createVerify, X509Certificate } from 'crypto';
import type { IWebhookFunctions } from 'n8n-workflow';

import { type AwsSnsMessage, verifySignature } from '../AwsSnsTriggerHelpers';

jest.mock('crypto', () => ({
	...jest.requireActual('crypto'),
	createVerify: jest.fn(),
	X509Certificate: jest.fn().mockImplementation(() => ({
		publicKey: 'public-key',
		validFrom: 'Jan 1 2020 GMT',
		validTo: 'Jan 1 2100 GMT',
	})),
}));

describe('AwsSnsTriggerHelpers', () => {
	const topicArn = 'arn:aws:sns:us-east-1:123456789012:MyTopic';
	const signingCertUrl =
		'https://sns.us-east-1.amazonaws.com/SimpleNotificationService-1234567890abcdef1234567890abcdef.pem';
	const certificate = '-----BEGIN CERTIFICATE-----\ncertificate\n-----END CERTIFICATE-----';
	const signature = 'c2lnbmF0dXJl';
	const notification: AwsSnsMessage = {
		Type: 'Notification',
		Message: 'Hello world!',
		MessageId: '22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324',
		TopicArn: topicArn,
		Subject: 'My First Message',
		Timestamp: '2012-05-02T00:54:06.655Z',
		SignatureVersion: '2',
		Signature: signature,
		SigningCertURL: signingCertUrl,
	};

	let mockWebhookFunctions: IWebhookFunctions;
	let update: jest.Mock;
	let end: jest.Mock;
	let verify: jest.Mock;

	beforeEach(() => {
		jest.clearAllMocks();

		update = jest.fn().mockReturnThis();
		end = jest.fn();
		verify = jest.fn().mockReturnValue(true);
		(createVerify as jest.Mock).mockReturnValue({ update, end, verify });

		mockWebhookFunctions = {
			helpers: {
				httpRequest: jest.fn().mockResolvedValue(certificate),
			},
		} as unknown as IWebhookFunctions;
	});

	it('returns true when the signature is valid', async () => {
		const result = await verifySignature.call(mockWebhookFunctions, notification, topicArn);

		expect(result).toBe(true);
		expect(mockWebhookFunctions.helpers.httpRequest).toHaveBeenCalledWith({
			method: 'GET',
			url: signingCertUrl,
			disableFollowRedirect: true,
			encoding: 'text',
			json: false,
		});
		expect(X509Certificate).toHaveBeenCalledWith(certificate);
		expect(createVerify).toHaveBeenCalledWith('RSA-SHA256');
		const expectedStringToSign = [
			'Message',
			notification.Message,
			'MessageId',
			notification.MessageId,
			'Subject',
			notification.Subject,
			'Timestamp',
			notification.Timestamp,
			'TopicArn',
			notification.TopicArn,
			'Type',
			notification.Type,
		].join('\n');
		expect(expectedStringToSign).not.toMatch(/\n$/);
		expect(update).toHaveBeenCalledWith(expectedStringToSign, 'utf8');
		expect(end).toHaveBeenCalled();
		expect(verify).toHaveBeenCalledWith('public-key', Buffer.from(signature, 'base64'));
	});

	it('returns false when the signature is invalid', async () => {
		verify.mockReturnValue(false);

		const result = await verifySignature.call(mockWebhookFunctions, notification, topicArn);

		expect(result).toBe(false);
	});

	it('returns false when signature fields are missing', async () => {
		const result = await verifySignature.call(
			mockWebhookFunctions,
			{ ...notification, Signature: undefined },
			topicArn,
		);

		expect(result).toBe(false);
		expect(mockWebhookFunctions.helpers.httpRequest).not.toHaveBeenCalled();
	});

	it('returns false when the signing certificate URL is not from SNS', async () => {
		const result = await verifySignature.call(
			mockWebhookFunctions,
			{ ...notification, SigningCertURL: 'https://example.com/cert.pem' },
			topicArn,
		);

		expect(result).toBe(false);
		expect(mockWebhookFunctions.helpers.httpRequest).not.toHaveBeenCalled();
	});

	it('returns false when the message topic does not match the node topic', async () => {
		const result = await verifySignature.call(
			mockWebhookFunctions,
			{
				...notification,
				TopicArn: 'arn:aws:sns:us-east-1:123456789012:OtherTopic',
			},
			topicArn,
		);

		expect(result).toBe(false);
		expect(mockWebhookFunctions.helpers.httpRequest).not.toHaveBeenCalled();
	});

	it('uses SHA1 for signature version 1', async () => {
		const result = await verifySignature.call(
			mockWebhookFunctions,
			{ ...notification, SignatureVersion: '1' },
			topicArn,
		);

		expect(result).toBe(true);
		expect(createVerify).toHaveBeenCalledWith('RSA-SHA1');
	});

	it('omits Subject from the string to sign when it is not present', async () => {
		const { Subject: _, ...message } = notification;

		await verifySignature.call(mockWebhookFunctions, message as AwsSnsMessage, topicArn);

		const expectedStringToSign = [
			'Message',
			message.Message,
			'MessageId',
			message.MessageId,
			'Timestamp',
			message.Timestamp,
			'TopicArn',
			message.TopicArn,
			'Type',
			message.Type,
		].join('\n');
		expect(expectedStringToSign).not.toMatch(/\n$/);
		expect(update).toHaveBeenCalledWith(expectedStringToSign, 'utf8');
	});

	it('includes Token in the string to sign for UnsubscribeConfirmation', async () => {
		const message: AwsSnsMessage = {
			Type: 'UnsubscribeConfirmation',
			Message: 'You have chosen to deactivate subscription.',
			MessageId: 'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
			SubscribeURL:
				'https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn=arn:aws:sns:us-east-1:123456789012:MyTopic&Token=abc123',
			Timestamp: '2012-05-02T00:54:06.655Z',
			Token: 'abc123',
			TopicArn: topicArn,
			SignatureVersion: '2',
			Signature: signature,
			SigningCertURL: signingCertUrl,
		};

		await verifySignature.call(mockWebhookFunctions, message, topicArn);

		const expectedStringToSign = [
			'Message',
			message.Message,
			'MessageId',
			message.MessageId,
			'SubscribeURL',
			message.SubscribeURL,
			'Timestamp',
			message.Timestamp,
			'Token',
			message.Token,
			'TopicArn',
			message.TopicArn,
			'Type',
			message.Type,
		].join('\n');
		expect(expectedStringToSign).not.toMatch(/\n$/);
		expect(update).toHaveBeenCalledWith(expectedStringToSign, 'utf8');
	});
});
